use cbash::cli::{run_cli, Cli};
use cbash::domain::ExitCode;
use clap::Parser;
use std::process;

fn main() {
    let cli = match Cli::try_parse() {
        Ok(parsed) => parsed,
        Err(err) => {
            let is_error = err.use_stderr();
            let _ = err.print();
            let code = if is_error {
                ExitCode::UsageError.i32_code()
            } else {
                ExitCode::Ok.i32_code()
            };
            process::exit(code);
        }
    };

    let code = run_cli(cli);
    process::exit(code.i32_code());
}
