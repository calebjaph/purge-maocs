pub mod analyze;
pub mod clean;
pub mod common;
pub mod config_cmd;
pub mod disk;
pub mod doctor;
pub mod find;
pub mod history;
pub mod monitor;
pub mod quarantine;
pub mod report;
pub mod restore;
pub mod scan;
pub mod schedule;
pub mod status;
pub mod update;

use crate::Context;
use crate::cli::Command;
use crate::error::Result;

pub fn dispatch(context: &Context, command: Command) -> Result<u8> {
    match command {
        Command::Scan(args) => scan::run(context, args),
        Command::Clean(args) => clean::run(context, args),
        Command::Analyze(args) => analyze::run(context, args),
        Command::Doctor(args) => doctor::run(context, args),
        Command::Status(args) => status::run(context, args),
        Command::History(args) => history::run(context, args),
        Command::Restore(args) => restore::run(context, args),
        Command::Quarantine(args) => quarantine::run(context, args),
        Command::Config(args) => config_cmd::run(context, args),
        Command::Update(args) => update::run(context, args),
        Command::Find(args) => find::run(context, args),
        Command::Disk(args) => disk::run(context, args),
        Command::Monitor(args) => monitor::run(context, args),
        Command::Report(args) => report::run(context, args),
        Command::Schedule(args) => schedule::run(context, args),
    }
}
