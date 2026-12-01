use crate::error::Result;
use crate::storage::AppPaths;

pub fn save_last_scan(paths: &AppPaths, report: &crate::engine::ScanReport) -> Result<()> {
    let data = serde_json::to_vec_pretty(report)
        .map_err(|error| crate::error::PurgeError::Message(error.to_string()))?;
    crate::util::fs::atomic_write(&paths.last_scan_file, &data)
}

pub fn load_last_scan(
    paths: &AppPaths,
) -> Result<Option<crate::engine::ScanReport>> {
    if !paths.last_scan_file.exists() {
        return Ok(None);
    }
    let data = std::fs::read(&paths.last_scan_file)
        .map_err(|error| crate::error::PurgeError::io(&paths.last_scan_file, error))?;
    let report = serde_json::from_slice(&data).map_err(|error| {
        crate::error::PurgeError::Message(format!(
            "last scan report is invalid ({}); run `purge scan` again: {error}",
            paths.last_scan_file.display()
        ))
    })?;
    Ok(Some(report))
}
