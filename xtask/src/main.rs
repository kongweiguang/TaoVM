// @author kongweiguang

use std::process::ExitCode;

/// Keep the process boundary boring: all task logic lives in the library so it
/// can be unit tested, while the binary only maps errors to an exit code.
fn main() -> ExitCode {
    match xtask::run(std::env::args().skip(1)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("xtask: {error}");
            ExitCode::FAILURE
        }
    }
}
