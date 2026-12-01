use std::process::ExitCode;

fn main() -> ExitCode {
    match purge::run_from_args() {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("purge: {error}");
            ExitCode::from(error.exit_code())
        }
    }
}
