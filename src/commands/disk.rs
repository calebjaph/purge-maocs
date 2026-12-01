use std::path::Path;

use crate::Context;
use crate::cli::DiskArgs;
use crate::error::{PurgeError, Result};
use crate::platform::macos::apfs;
use crate::util::bytes::format_bytes;
use crate::util::output::{Table, terminal_width};

pub fn run(context: &Context, args: DiskArgs) -> Result<u8> {
    let report = apfs::disk_report(Path::new("/"))?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|error| PurgeError::Message(error.to_string()))?
        );
        return Ok(0);
    }
    if context.output.quiet {
        return Ok(0);
    }
    let output = &context.output;
    println!();
    output.heading("PURGE  /  APFS STORAGE");
    println!(
        "{}  ·  {}  ·  used {} / {} ({:.1}%)  ·  available {}",
        report
            .volume
            .as_ref()
            .and_then(|volume| volume.volume_name.clone())
            .unwrap_or_else(|| report.stats.mount_point.clone()),
        report.stats.filesystem_type,
        format_bytes(report.stats.used_bytes),
        format_bytes(report.stats.total_bytes),
        report.stats.used_percent(),
        format_bytes(report.stats.available_bytes)
    );
    if let Some(volume) = &report.volume {
        println!(
            "device {}  ·  FileVault {}  ·  snapshot {}  ·  container free {}",
            volume.device_node.as_deref().unwrap_or("unknown"),
            volume
                .filevault
                .map_or("unknown".to_string(), |value| value.to_string()),
            volume.snapshot.as_deref().unwrap_or("none"),
            volume
                .apfs_container_free
                .map_or_else(|| "unknown".to_string(), format_bytes)
        );
    }
    println!();
    output.heading("APFS volumes");
    let mut table = Table::new(&["CONTAINER", "VOLUME", "DEVICE", "ROLES", "IN USE"]);
    for container in &report.containers {
        for volume in &container.volumes {
            table.push(vec![
                container.reference.clone(),
                volume.name.clone(),
                volume.device.clone(),
                volume.roles.join(","),
                format_bytes(volume.capacity_in_use),
            ]);
        }
    }
    table.print(terminal_width().min(150));
    let backups = crate::modules::backups::report(&context.paths.home);
    println!();
    output.heading("Local iOS backups (protected, never cleaned)");
    match backups {
        Ok(report) if !report.backups.is_empty() => {
            for backup in &report.backups {
                println!(
                    "  {}  ·  {}  ·  {}",
                    backup.name,
                    backup.modified,
                    backup.path.display()
                );
            }
        }
        Ok(_) => println!("  none"),
        Err(error) => println!("  unavailable: {error}"),
    }
    println!();
    output.heading("Local snapshots (informational, never deleted)");
    if report.local_snapshots.is_empty() {
        println!("  none");
    }
    for snapshot in &report.local_snapshots {
        println!("  {snapshot}");
    }
    println!();
    for note in &report.notes {
        println!("{}", output.muted(note));
    }
    Ok(0)
}
