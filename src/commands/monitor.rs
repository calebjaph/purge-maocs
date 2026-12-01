use std::io::{IsTerminal, Write};
use std::time::Duration;

use serde::Serialize;

use crate::Context;
use crate::cli::MonitorArgs;
use crate::error::{PurgeError, Result};
use crate::platform::macos::filesystem::statfs;
use crate::util::bytes::format_bytes;

#[derive(Serialize)]
struct Sample {
    timestamp: String,
    filesystem: String,
    total_bytes: u64,
    used_bytes: u64,
    available_bytes: u64,
    used_percent: f64,
}

pub fn run(context: &Context, args: MonitorArgs) -> Result<u8> {
    if args.interval == 0 {
        return Err(PurgeError::InvalidInput(
            "monitor interval must be at least 1 second".into(),
        ));
    }
    let cancel = crate::cancel_token();
    let tty = std::io::stdout().is_terminal() && !args.json && !context.output.quiet;
    loop {
        if cancel.is_cancelled() {
            if tty {
                print!("\x1b[?25h");
                let _ = std::io::stdout().flush();
            }
            return Ok(crate::error::exit::CANCELLED);
        }
        let stats = statfs(std::path::Path::new("/"))?;
        let sample = Sample {
            timestamp: crate::util::time::now_rfc3339(),
            filesystem: stats.filesystem_type.clone(),
            total_bytes: stats.total_bytes,
            used_bytes: stats.used_bytes,
            available_bytes: stats.available_bytes,
            used_percent: stats.used_percent(),
        };
        if args.json {
            println!(
                "{}",
                serde_json::to_string(&sample)
                    .map_err(|error| PurgeError::Message(error.to_string()))?
            );
        } else if tty {
            print!("\x1b[2J\x1b[H\x1b[?25l");
            println!("PURGE  /  STORAGE MONITOR  (Ctrl+C to stop)");
            println!();
            println!(
                "used      {} / {}  ({:.1}%)",
                format_bytes(sample.used_bytes),
                format_bytes(sample.total_bytes),
                sample.used_percent
            );
            println!("available {}", format_bytes(sample.available_bytes));
            println!("sampled   {}", sample.timestamp);
            println!();
            println!(
                "Purge reports available capacity; APFS purgeable and snapshot space are not promised."
            );
            let _ = std::io::stdout().flush();
        } else if !context.output.quiet {
            println!(
                "{} used {} / {} ({:.1}%) available {}",
                sample.timestamp,
                format_bytes(sample.used_bytes),
                format_bytes(sample.total_bytes),
                sample.used_percent,
                format_bytes(sample.available_bytes)
            );
        }
        if args.once {
            if tty {
                print!("\x1b[?25h");
                let _ = std::io::stdout().flush();
            }
            return Ok(0);
        }
        let mut slept = 0_u64;
        while slept < args.interval * 1000 {
            if cancel.is_cancelled() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
            slept += 200;
        }
    }
}
