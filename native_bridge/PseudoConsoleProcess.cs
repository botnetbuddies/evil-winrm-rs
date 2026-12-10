using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

namespace Ewr.Native
{
    internal sealed class PseudoConsoleProcess : IDisposable
    {
        private const int ExtendedStartupInfoPresent = 0x00080000;
        private const int PseudoConsoleAttribute = 0x00020016;

        private IntPtr process;
        private IntPtr console;

        public StreamWriter Input { get; private set; }
        public StreamReader Output { get; private set; }

        private PseudoConsoleProcess(IntPtr process, IntPtr console, StreamWriter input, StreamReader output)
        {
            this.process = process;
            this.console = console;
            Input = input;
            Output = output;
        }

        public bool HasExited { get { return WaitForSingleObject(process, 0) == 0; } }

        public static PseudoConsoleProcess Start(string fileName, string arguments, string directory)
        {
            IntPtr inputRead = IntPtr.Zero;
            IntPtr inputWrite = IntPtr.Zero;
            IntPtr outputRead = IntPtr.Zero;
            IntPtr outputWrite = IntPtr.Zero;
            IntPtr console = IntPtr.Zero;
            IntPtr attributes = IntPtr.Zero;
            IntPtr process = IntPtr.Zero;
            IntPtr thread = IntPtr.Zero;
            try
            {
                if (!CreatePipe(out inputRead, out inputWrite, IntPtr.Zero, 0) ||
                    !CreatePipe(out outputRead, out outputWrite, IntPtr.Zero, 0))
                    throw new Win32Exception(Marshal.GetLastWin32Error());

                int result = CreatePseudoConsole(new Coord(120, 40), inputRead, outputWrite, 0, out console);
                if (result != 0)
                    throw new InvalidOperationException("CreatePseudoConsole failed: 0x" + result.ToString("X8"));

                IntPtr size = IntPtr.Zero;
                InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
                attributes = Marshal.AllocHGlobal(size);
                if (!InitializeProcThreadAttributeList(attributes, 1, 0, ref size))
                    throw new Win32Exception(Marshal.GetLastWin32Error());

                if (!UpdateProcThreadAttribute(attributes, 0, (IntPtr)PseudoConsoleAttribute,
                    console, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error());

                var startup = new StartupInfoEx();
                startup.StartupInfo.Size = Marshal.SizeOf(typeof(StartupInfoEx));
                startup.AttributeList = attributes;
                ProcessInformation information;
                var commandLine = new StringBuilder("\"" + fileName + "\" " + arguments);
                if (!CreateProcess(fileName, commandLine, IntPtr.Zero, IntPtr.Zero, false,
                    ExtendedStartupInfoPresent, IntPtr.Zero, directory, ref startup, out information))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                process = information.Process;
                thread = information.Thread;

                CloseHandle(inputRead);
                inputRead = IntPtr.Zero;
                CloseHandle(outputWrite);
                outputWrite = IntPtr.Zero;

                var input = new StreamWriter(new FileStream(new SafeFileHandle(inputWrite, true),
                    FileAccess.Write, 4096, false), new UTF8Encoding(false));
                inputWrite = IntPtr.Zero;
                input.NewLine = "\r";
                input.AutoFlush = true;
                var output = new StreamReader(new FileStream(new SafeFileHandle(outputRead, true),
                    FileAccess.Read, 4096, false), new UTF8Encoding(false));
                outputRead = IntPtr.Zero;

                var started = new PseudoConsoleProcess(process, console, input, output);
                process = IntPtr.Zero;
                console = IntPtr.Zero;
                return started;
            }
            catch
            {
                if (process != IntPtr.Zero) TerminateProcess(process, 1);
                throw;
            }
            finally
            {
                if (attributes != IntPtr.Zero)
                {
                    DeleteProcThreadAttributeList(attributes);
                    Marshal.FreeHGlobal(attributes);
                }
                if (thread != IntPtr.Zero) CloseHandle(thread);
                if (process != IntPtr.Zero) CloseHandle(process);
                if (console != IntPtr.Zero) ClosePseudoConsole(console);
                if (inputRead != IntPtr.Zero) CloseHandle(inputRead);
                if (inputWrite != IntPtr.Zero) CloseHandle(inputWrite);
                if (outputRead != IntPtr.Zero) CloseHandle(outputRead);
                if (outputWrite != IntPtr.Zero) CloseHandle(outputWrite);
            }
        }

        public void WaitForExit()
        {
            WaitForSingleObject(process, uint.MaxValue);
            CloseConsole();
        }

        public void Kill()
        {
            if (!HasExited && !TerminateProcess(process, 1))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        public void Dispose()
        {
            Input.Dispose();
            Output.Dispose();
            CloseConsole();
            if (process != IntPtr.Zero)
            {
                CloseHandle(process);
                process = IntPtr.Zero;
            }
        }

        private void CloseConsole()
        {
            IntPtr current = Interlocked.Exchange(ref console, IntPtr.Zero);
            if (current != IntPtr.Zero) ClosePseudoConsole(current);
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Coord
        {
            public short X;
            public short Y;
            public Coord(short x, short y) { X = x; Y = y; }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct StartupInfo
        {
            public int Size;
            public IntPtr Reserved;
            public IntPtr Desktop;
            public IntPtr Title;
            public int X;
            public int Y;
            public int XSize;
            public int YSize;
            public int XCountChars;
            public int YCountChars;
            public int FillAttribute;
            public int Flags;
            public short ShowWindow;
            public short Reserved2;
            public IntPtr ReservedData;
            public IntPtr StandardInput;
            public IntPtr StandardOutput;
            public IntPtr StandardError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct StartupInfoEx
        {
            public StartupInfo StartupInfo;
            public IntPtr AttributeList;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessInformation
        {
            public IntPtr Process;
            public IntPtr Thread;
            public int ProcessId;
            public int ThreadId;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CreatePipe(out IntPtr read, out IntPtr write, IntPtr attributes, int size);

        [DllImport("kernel32.dll")]
        private static extern int CreatePseudoConsole(Coord size, IntPtr input, IntPtr output, int flags, out IntPtr console);

        [DllImport("kernel32.dll")]
        private static extern void ClosePseudoConsole(IntPtr console);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool UpdateProcThreadAttribute(IntPtr list, int flags, IntPtr attribute,
            IntPtr value, IntPtr size, IntPtr previousValue, IntPtr returnSize);

        [DllImport("kernel32.dll")]
        private static extern void DeleteProcThreadAttributeList(IntPtr list);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateProcess(string application, StringBuilder commandLine,
            IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles, int creationFlags,
            IntPtr environment, string currentDirectory, ref StartupInfoEx startup, out ProcessInformation information);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(IntPtr process, int exitCode);

        [DllImport("kernel32.dll")]
        private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr handle);
    }
}
