use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    for path in [
        "native_bridge/Ewr.NativeBridge.csproj",
        "native_bridge/InvokeEwrNativeCommand.cs",
        "native_bridge/PseudoConsoleProcess.cs",
    ] {
        println!("cargo:rerun-if-changed={path}");
    }

    let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo did not set OUT_DIR"));
    let status = Command::new("dotnet")
        .args([
            "build",
            "native_bridge/Ewr.NativeBridge.csproj",
            "--configuration",
            "Release",
            "--nologo",
            "--output",
        ])
        .arg(&output)
        .status()
        .expect("building the native bridge requires the .NET 8 SDK");
    assert!(status.success(), "native bridge build failed");
}
