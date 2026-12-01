pub mod cli;
pub mod commands;
pub mod config;
pub mod engine;
pub mod error;
pub mod model;
pub mod modules;
pub mod platform;
pub mod reporting;
pub mod safety;
pub mod storage;
pub mod tui;
pub mod util;

use clap::{CommandFactory, Parser};

use crate::cli::{Cli, Command};
use crate::config::{Config, Profile};
use crate::error::Result;
use crate::storage::AppPaths;
use crate::util::cancel::CancelToken;
use crate::util::output::Output;

#[derive(Debug, Clone)]
pub struct Context {
    pub paths: AppPaths,
    pub config: Config,
    pub config_warnings: Vec<String>,
    pub config_error: Option<String>,
    pub profile: Profile,
    pub output: Output,
}

pub fn run_from_args() -> Result<u8> {
    let cli = Cli::parse();
    run(cli)
}

pub fn run(cli: Cli) -> Result<u8> {
    crate::util::cancel::install_signal_handlers();
    let paths = AppPaths::discover()?;
    let loaded = Config::load(&paths);
    let is_doctor = matches!(cli.command, Some(Command::Doctor(_)));
    let (config, config_warnings, config_error) = match loaded {
        Ok(loaded) => (loaded.config, loaded.warnings, None),
        Err(error) if is_doctor => (
            Config::default(),
            vec![format!("configuration could not be loaded: {error}")],
            Some(error.to_string()),
        ),
        Err(error) => return Err(error),
    };
    let profile = config.effective_profile(cli.profile);
    if paths.ensure_layout().is_ok() {
        crate::util::logging::init(&paths.log_file);
    }
    let output = Output::new(cli.no_color, cli.quiet, false);
    let context = Context {
        paths,
        config,
        config_warnings,
        config_error,
        profile,
        output,
    };
    if !context.config_warnings.is_empty() && !cli.quiet {
        for warning in &context.config_warnings {
            context.output.warn(&format!("config: {warning}"));
        }
    }
    match cli.command {
        Some(command) => commands::dispatch(&context, command),
        None => {
            if crate::util::cancel::is_interactive_terminal() {
                tui::run_dashboard(&context)
            } else {
                let mut command = Cli::command();
                command
                    .print_help()
                    .map_err(|error| crate::error::PurgeError::io("stdout", error))?;
                println!();
                Ok(0)
            }
        }
    }
}

/// Entry point used by the binary. Kept separate so integration tests can call
/// command functions with isolated temporary directories.
pub fn cancel_token() -> CancelToken {
    CancelToken::global()
}
