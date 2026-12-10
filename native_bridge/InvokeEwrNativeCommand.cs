using System;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Host;
using System.Reflection;
using System.Threading.Tasks;

namespace Ewr.Native
{
    [Cmdlet(VerbsLifecycle.Invoke, "EwrNative")]
    public sealed class InvokeEwrNativeCommand : PSCmdlet
    {
        [Parameter(Mandatory = true, Position = 0)]
        public string FileName { get; set; }

        [Parameter]
        public string Arguments { get; set; }

        [Parameter(Mandatory = true)]
        public string EndMarker { get; set; }

        [Parameter(Mandatory = true)]
        public string StopMarker { get; set; }

        [Parameter(ValueFromPipeline = true)]
        public string InputObject { get; set; }

        private PseudoConsoleProcess process;
        private Task output;
        private readonly object writeGate = new object();
        private object transport;
        private MethodInfo flush;
        private static readonly object[] FlushArguments = { Array.Empty<byte>(), true, false, false };

        protected override void BeginProcessing()
        {
            var ui = Host.UI;
            try
            {
                const BindingFlags flags = BindingFlags.Instance | BindingFlags.NonPublic;
                var externalUi = ui.GetType().GetField("_externalUI", flags)
                    ?? ui.GetType().GetField("externalUI", flags);
                var remoteUi = externalUi.GetValue(ui);
                var executor = remoteUi.GetType().GetField("_serverMethodExecutor", flags).GetValue(remoteUi);
                transport = executor.GetType().GetField("_transportManager", flags).GetValue(executor);
                flush = transport.GetType().GetMethod("SendDataToClient", flags, null,
                    new[] { typeof(byte[]), typeof(bool), typeof(bool), typeof(bool) }, null);
            }
            catch (Exception)
            {
                flush = null;
            }
            process = PseudoConsoleProcess.Start(
                SessionState.Path.GetUnresolvedProviderPathFromPSPath(FileName),
                Arguments ?? "",
                SessionState.Path.CurrentFileSystemLocation.Path);
            var stdout = Task.Run(() => Copy(process.Output, ui));
            output = Task.Run(() =>
            {
                try
                {
                    process.WaitForExit();
                    stdout.GetAwaiter().GetResult();
                }
                finally
                {
                    lock (writeGate)
                    {
                        ui.Write(EndMarker);
                        Flush();
                    }
                }
            });
        }

        private void Copy(StreamReader source, PSHostUserInterface ui)
        {
            var buffer = new char[4096];
            int count;
            while ((count = source.Read(buffer, 0, buffer.Length)) > 0)
            {
                lock (writeGate)
                {
                    ui.Write(new string(buffer, 0, count));
                    Flush();
                }
            }
        }

        private void Flush()
        {
            if (flush == null) return;
            try
            {
                // PSRP host writes are buffered by WSMan; this flushes their framed output.
                flush.Invoke(transport, FlushArguments);
            }
            catch (Exception)
            {
                flush = null;
            }
        }

        protected override void ProcessRecord()
        {
            if (InputObject == StopMarker)
            {
                StopChild();
                return;
            }
            if (InputObject == null || process.HasExited) return;
            try
            {
                process.Input.WriteLine(InputObject);
                process.Input.Flush();
            }
            catch (IOException) when (process.HasExited) { }
        }

        protected override void EndProcessing()
        {
            try
            {
                process.Input.Close();
                output.GetAwaiter().GetResult();
            }
            finally
            {
                process.Dispose();
            }
        }

        protected override void StopProcessing()
        {
            StopChild();
        }

        private void StopChild()
        {
            if (process == null) return;
            if (!process.HasExited) process.Kill();
        }
    }
}
