//! Barbican command line entry point.
#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && (args[0] == "-v" || args[0] == "-V") {
        eprintln!("barbican version: barbican/{}", env!("CARGO_PKG_VERSION"));
        ExitCode::SUCCESS
    } else {
        eprintln!("barbican: server runtime and configuration testing are not implemented yet");
        ExitCode::FAILURE
    }
}
