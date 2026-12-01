use std::env;
use std::io;
use std::path::Path;
use std::process::{Command, ExitCode};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

pub fn dispatch() -> Option<ExitCode> {
    let mut args = env::args_os().skip(1);
    let name = args.next()?;
    let name = match name.to_str()? {
        "icloudpd" => "icloudpd",
        "icloud" => "icloud",
        _ => return None,
    };
    let executable = format!("{name}{}", env::consts::EXE_SUFFIX);
    let mut command = match option_env!("ICLOUDPD_OPTIMIZER_UPSTREAM_DIR") {
        Some(dir) => Command::new(Path::new(dir).join(executable)),
        None => Command::new(executable),
    };
    command.args(args);

    #[cfg(unix)]
    let error = command.exec();
    #[cfg(not(unix))]
    let error = match command.status() {
        Ok(status) => std::process::exit(status.code().unwrap_or(1)),
        Err(error) => error,
    };

    let code = if error.kind() == io::ErrorKind::NotFound {
        127
    } else {
        126
    };
    eprintln!("could not run upstream {name} (v1.35.0): {error}");
    Some(ExitCode::from(code))
}
