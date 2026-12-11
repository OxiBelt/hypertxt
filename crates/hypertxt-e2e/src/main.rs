//! The hypertxt peer of the Docker end-to-end tests (`tests/e2e/`).
//!
//! The harness runs this binary in a container as an HTTP client or server
//! against other implementations. hypertxt implements no protocol yet, so
//! the binary only reports which protocols it can run (`capabilities`,
//! none so far) and its version. The harness keeps every scenario that
//! needs hypertxt pending until the protocol appears in `capabilities`, and
//! fails when the two disagree (`tests/e2e/README.md`).

use std::process::ExitCode;

/// Protocols this peer can run, in the harness's names (`http/1.1`, `h2`,
/// `h2c`). Empty until the protocol layers are implemented.
const CAPABILITIES: &[&str] = &[];

const USAGE: &str = "usage: hypertxt-e2e <capabilities | version>";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(command), None) = (args.next(), args.next()) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    match command.as_str() {
        "capabilities" => {
            // One protocol name per line.
            for protocol in CAPABILITIES {
                println!("{protocol}");
            }
            ExitCode::SUCCESS
        }
        "version" => {
            println!("hypertxt-e2e {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("unknown command `{command}`\n{USAGE}");
            ExitCode::from(2)
        }
    }
}
