use std::fs::OpenOptions;
use std::io::Write;
use std::sync::{Arc, Mutex};

use tracing_subscriber::EnvFilter;

struct SharedWriter(Arc<Mutex<std::fs::File>>);

impl Clone for SharedWriter {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl Write for SharedWriter {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        match self.0.lock() {
            Ok(mut file) => file.write(buffer),
            Err(_) => Ok(buffer.len()),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self.0.lock() {
            Ok(mut file) => file.flush(),
            Err(_) => Ok(()),
        }
    }
}

/// Initializes local structured logging. Logging failures never block the CLI.
pub fn init(path: &std::path::Path) {
    if std::fs::metadata(path).is_ok_and(|metadata| metadata.len() > 5 * 1024 * 1024) {
        let rotated = path.with_extension("log.1");
        let _ = std::fs::rename(path, rotated);
    }
    let Ok(file) = OpenOptions::new().create(true).append(true).open(path) else {
        return;
    };
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    let writer = SharedWriter(Arc::new(Mutex::new(file)));
    let make_writer = {
        let writer = writer.clone();
        move || writer.clone()
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("purge=info"));
    let _ = tracing_subscriber::fmt()
        .with_writer(make_writer)
        .with_ansi(false)
        .with_env_filter(filter)
        .try_init();
}
