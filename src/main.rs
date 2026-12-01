use std::process::ExitCode;

mod upstream;

fn main() -> ExitCode {
    if let Some(exit) = upstream::dispatch() {
        return exit;
    }
    match icloudpd_optimizer::cli::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
