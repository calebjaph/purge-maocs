use crate::cli::{ScheduleArgs, ScheduleCommand};
use crate::engine::scheduler;
use crate::error::Result;
use crate::util::output::confirm_destructive;
use crate::Context;

pub fn run(context: &Context, args: ScheduleArgs) -> Result<u8> {
    match args.command {
        ScheduleCommand::Scan { weekly, yes } => {
            crate::platform::macos::permissions::require_not_root()?;
            if !context.output.quiet {
                println!();
                context.output.heading("PURGE  /  SCHEDULE SCAN");
                println!(
                    "This installs a user LaunchAgent that runs `purge scan --json` {} at 03:00.",
                    if weekly { "weekly on Sunday" } else { "daily" }
                );
                println!("It never cleans, quarantines or deletes anything.");
                println!("A new persistent user service will be created at:");
                println!("  {}", context.paths.schedule_plist.display());
            }
            if !yes
                && !confirm_destructive("Install this scan-only LaunchAgent?")?
            {
                context.output.info("Cancelled. Nothing installed.");
                return Ok(130);
            }
            let info = scheduler::install(&context.paths, weekly)?;
            println!(
                "{}",
                context
                    .output
                    .success(&format!("Installed {}", info.path.display()))
            );
            context.output.warn(&info.warning);
            println!("View it with `purge schedule list`; remove it with `purge schedule remove`.");
            Ok(0)
        }
        ScheduleCommand::List => {
            let info = scheduler::inspect(&context.paths)?;
            if context.output.quiet {
                return Ok(0);
            }
            if !info.installed {
                println!("No Purge LaunchAgent is installed.");
                return Ok(0);
            }
            println!("label: {}", scheduler::plist_label());
            println!("path: {}", info.path.display());
            println!(
                "cadence: {}",
                info.weekly
                    .map_or("unknown".to_string(), |weekly| {
                        if weekly { "weekly" } else { "daily" }.to_string()
                    })
            );
            println!("arguments: {}", info.arguments.join(" "));
            println!("{}", info.warning);
            Ok(0)
        }
        ScheduleCommand::Remove { yes } => {
            crate::platform::macos::permissions::require_not_root()?;
            if !yes && !confirm_destructive("Remove the Purge scan LaunchAgent?")? {
                context.output.info("Cancelled. Nothing changed.");
                return Ok(130);
            }
            let removed = scheduler::remove(&context.paths)?;
            if removed {
                println!("{}", context.output.success("LaunchAgent removed."));
            } else {
                context.output.info("No Purge LaunchAgent was installed.");
            }
            Ok(0)
        }
    }
}
