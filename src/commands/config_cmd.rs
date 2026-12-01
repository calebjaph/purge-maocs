use crate::Context;
use crate::cli::{ConfigArgs, ConfigCommand};
use crate::config::Config;
use crate::error::{PurgeError, Result};
use crate::util::fs::atomic_write;

pub fn run(context: &Context, args: ConfigArgs) -> Result<u8> {
    match args.command.unwrap_or(ConfigCommand::Show) {
        ConfigCommand::Show => show(context),
        ConfigCommand::Path => {
            println!("{}", context.paths.config_file.display());
            Ok(0)
        }
        ConfigCommand::Init => init(context),
        ConfigCommand::Validate => validate(context),
    }
}

fn show(context: &Context) -> Result<u8> {
    if let Some(error) = &context.config_error {
        return Err(PurgeError::Config(error.clone()));
    }
    let toml = context.config.to_toml()?;
    println!("# effective configuration (safety invariants applied)");
    println!("# file: {}", context.paths.config_file.display());
    println!("{toml}");
    for warning in &context.config_warnings {
        eprintln!("warning: {warning}");
    }
    Ok(0)
}

fn init(context: &Context) -> Result<u8> {
    if context.paths.config_file.exists() {
        return Err(PurgeError::Safety(format!(
            "configuration already exists: {}; Purge never overwrites it",
            context.paths.config_file.display()
        )));
    }
    Config::save_template(&context.paths)?;
    println!("Created {}", context.paths.config_file.display());
    println!("Purge never overwrites an existing configuration.");
    Ok(0)
}

fn validate(context: &Context) -> Result<u8> {
    if let Some(error) = &context.config_error {
        context
            .output
            .error(&format!("invalid configuration: {error}"));
        return Ok(crate::error::exit::USAGE);
    }
    if !context.paths.config_file.exists() {
        context
            .output
            .info("No configuration file; built-in defaults are valid.");
    } else {
        println!(
            "{}",
            context.output.success(&format!(
                "Configuration valid: {}",
                context.paths.config_file.display()
            ))
        );
    }
    for warning in &context.config_warnings {
        context.output.warn(warning);
    }
    Ok(0)
}

#[allow(dead_code)]
fn _atomic_writer_used() {
    let _ = atomic_write;
}
