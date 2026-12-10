use super::completion::words::explicit_remote_path;
use crate::{
    command::{Token, tokenize},
    session::{ConsoleEvent, Session},
};
use anyhow::{Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use psrp_rs::{Command, PsValue};
use std::{
    fs::File,
    io::{self, IsTerminal, Write},
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

pub(super) fn parse_invocation(line: &str) -> Result<Vec<String>> {
    if line.contains(['>', '<', '&', '$', '(', ')', '#']) {
        bail!("interactive accepts only a direct remote .exe path and literal arguments");
    }
    let mut words = Vec::new();
    for token in tokenize(line, true)? {
        match token {
            Token::Word(word) => words.push(word),
            _ => bail!("interactive accepts only a direct remote .exe path and literal arguments"),
        }
    }
    let Some(path) = words.first() else {
        bail!("usage: interactive <remote.exe> [arguments...]");
    };
    if !path.to_ascii_lowercase().ends_with(".exe") || !explicit_remote_path(path) {
        bail!("interactive requires an explicit remote .exe path");
    }
    Ok(words)
}

fn windows_argument(value: &str) -> String {
    let mut quoted = String::from("\"");
    let mut slashes = 0;
    for character in value.chars() {
        match character {
            '\\' => slashes += 1,
            '"' => {
                quoted.push_str(&"\\".repeat(slashes * 2 + 1));
                quoted.push('"');
                slashes = 0;
            }
            _ => {
                quoted.push_str(&"\\".repeat(slashes));
                slashes = 0;
                quoted.push(character);
            }
        }
    }
    quoted.push_str(&"\\".repeat(slashes * 2));
    quoted.push('"');
    quoted
}

async fn load(session: &Session) -> Result<()> {
    if session
        .raw("(Get-Command Invoke-EwrNative -ErrorAction SilentlyContinue).Name")
        .await?
        .trim()
        == "Invoke-EwrNative"
    {
        return Ok(());
    }
    let assembly = B64.encode(include_bytes!(concat!(
        env!("OUT_DIR"),
        "/Ewr.NativeBridge.dll"
    )));
    session
        .raw(&format!(
            "Import-Module -Assembly ([Reflection.Assembly]::Load([Convert]::FromBase64String('{assembly}'))) -ErrorAction Stop"
        ))
        .await?;
    Ok(())
}

fn show(event: ConsoleEvent, log: &mut Option<File>) -> Result<()> {
    match event {
        ConsoleEvent::Text(text) => {
            print!("{text}");
            io::stdout().flush()?;
            if let Some(log) = log {
                log.write_all(text.as_bytes())?;
            }
        }
        ConsoleEvent::ClearScreen if io::stdout().is_terminal() => {
            print!("\x1b[2J\x1b[H");
            io::stdout().flush()?;
        }
        ConsoleEvent::ClearScreen => (),
    }
    Ok(())
}

pub(super) async fn run(session: &Session, words: &[String], log: &mut Option<File>) -> Result<()> {
    load(session).await?;
    let marker = format!("__EWR_NATIVE_EXIT_{}__", uuid::Uuid::new_v4().simple());
    let stop_marker = format!("__EWR_NATIVE_STOP_{}__", uuid::Uuid::new_v4().simple());
    let arguments = words[1..]
        .iter()
        .map(|word| windows_argument(word))
        .collect::<Vec<_>>()
        .join(" ");
    let command = Command::new("Invoke-EwrNative")
        .with_parameter("FileName", PsValue::String(words[0].clone()))
        .with_parameter("Arguments", PsValue::String(arguments))
        .with_parameter("EndMarker", PsValue::String(marker.clone()))
        .with_parameter("StopMarker", PsValue::String(stop_marker.clone()));
    let mut input = NativeInput::new()?;
    let (input_tx, input_rx) = mpsc::channel(8);
    let (live_tx, mut live_rx) = mpsc::channel(32);
    let cancel = CancellationToken::new();
    let running = session.clone();
    let running_cancel = cancel.clone();
    let mut executing = tokio::spawn(async move {
        running
            .command_live_with_input(command, input_rx, live_tx, running_cancel)
            .await
    });
    let mut input_tx = Some(input_tx);
    let mut buffer = [0u8; 4096];
    let mut pending = Vec::new();
    let mut live_open = true;
    let mut interrupted = false;
    let result = loop {
        tokio::select! {
            result = &mut executing => break result??,
            event = live_rx.recv(), if live_open => {
                match event {
                    Some(ConsoleEvent::Text(text)) if text == marker => input_tx = None,
                    Some(event) => show(event, log)?,
                    None => live_open = false,
                }
            }
            read = input.read(&mut buffer), if input_tx.is_some() && !interrupted => {
                let count = read?;
                if count == 0 {
                    if !pending.is_empty() {
                        let sender = input_tx.as_ref().unwrap().clone();
                        let _ = sender.send(PsValue::String(String::from_utf8_lossy(&pending).into_owned())).await;
                    }
                    input_tx = None;
                } else {
                    for byte in &buffer[..count] {
                        if *byte == b'\n' {
                            if pending.last() == Some(&b'\r') { pending.pop(); }
                            let line = String::from_utf8_lossy(&pending).into_owned();
                            let sender = input_tx.as_ref().unwrap().clone();
                            if sender.send(PsValue::String(line)).await.is_err() {
                                input_tx = None;
                                break;
                            }
                            pending.clear();
                        } else {
                            pending.push(*byte);
                        }
                    }
                }
            }
            _ = tokio::signal::ctrl_c() => {
                if let Some(sender) = input_tx.as_ref() {
                    let _ = sender.send(PsValue::String(stop_marker.clone())).await;
                }
                interrupted = true;
            }
        }
    };
    while let Ok(event) = live_rx.try_recv() {
        if !matches!(&event, ConsoleEvent::Text(text) if text == &marker) {
            show(event, log)?;
        }
    }
    if interrupted {
        return Err(anyhow::anyhow!("operation cancelled"));
    }
    result.checked().map(|_| ())
}

#[cfg(unix)]
struct NativeInput {
    fd: tokio::io::unix::AsyncFd<io::Stdin>,
    flags: i32,
}

#[cfg(unix)]
impl Drop for NativeInput {
    fn drop(&mut self) {
        unsafe {
            nix::libc::fcntl(0, nix::libc::F_SETFL, self.flags);
        }
    }
}

#[cfg(unix)]
impl NativeInput {
    fn new() -> io::Result<Self> {
        let flags = unsafe { nix::libc::fcntl(0, nix::libc::F_GETFL) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { nix::libc::fcntl(0, nix::libc::F_SETFL, flags | nix::libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = match unsafe { tokio::io::unix::AsyncFd::register(io::stdin()) } {
            Ok(fd) => fd,
            Err(error) => {
                unsafe {
                    nix::libc::fcntl(0, nix::libc::F_SETFL, flags);
                }
                return Err(error.into());
            }
        };
        Ok(Self { fd, flags })
    }

    async fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut ready = self.fd.readable().await?;
            match ready.try_io(|_| {
                let count = unsafe { nix::libc::read(0, buffer.as_mut_ptr().cast(), buffer.len()) };
                if count < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(count as usize)
                }
            }) {
                Ok(result) => return result,
                Err(_) => continue,
            }
        }
    }
}

#[cfg(not(unix))]
struct NativeInput(tokio::io::Stdin);

#[cfg(not(unix))]
impl NativeInput {
    fn new() -> io::Result<Self> {
        Ok(Self(tokio::io::stdin()))
    }

    async fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        use tokio::io::AsyncReadExt;
        self.0.read(buffer).await
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_invocation, windows_argument};

    #[test]
    fn interactive_requires_a_direct_remote_executable() {
        assert_eq!(
            parse_invocation(r".\tool.exe").unwrap(),
            vec![r".\tool.exe".to_owned()]
        );
        assert_eq!(
            parse_invocation(r#".\tool.exe "a b""#).unwrap(),
            vec![r".\tool.exe".to_owned(), "a b".to_owned()]
        );
        for line in [
            "",
            r".\tool.exe | Out-String",
            r".\tool.exe > out.txt",
            r".\tool.exe $env:ARG",
            r"Write-Output .\tool.exe",
            r"tool.exe",
        ] {
            assert!(parse_invocation(line).is_err(), "{line}");
        }
    }

    #[test]
    fn native_arguments_preserve_quotes_and_trailing_slashes() {
        assert_eq!(windows_argument("a b"), "\"a b\"");
        assert_eq!(windows_argument("a\"b"), "\"a\\\"b\"");
        assert_eq!(windows_argument("C:\\folder\\"), "\"C:\\folder\\\\\"");
    }
}
