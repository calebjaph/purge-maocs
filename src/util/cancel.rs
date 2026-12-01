use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::{PurgeError, Result};

static GLOBAL_CANCELLED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_signal: libc::c_int) {
    // Only an atomic store is performed here; this is safe in a signal handler.
    GLOBAL_CANCELLED.store(true, Ordering::SeqCst);
}

/// Installs SIGINT/SIGTERM handlers once. Purge never terminates mid-rename:
/// long operations poll the token and finish their current atomic step.
pub fn install_signal_handlers() {
    // SAFETY: `signal` is called with a valid, async-signal-safe handler.
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
    }
}

#[derive(Clone, Debug, Default)]
pub struct CancelToken {
    locals: Vec<Arc<AtomicBool>>,
}

impl CancelToken {
    #[must_use]
    pub fn new_local() -> Self {
        Self {
            locals: vec![Arc::new(AtomicBool::new(false))],
        }
    }

    #[must_use]
    pub fn global() -> Self {
        Self { locals: Vec::new() }
    }

    /// Combines several tokens. Cancelling the merged token sets every local
    /// flag; checks always include the process-wide signal flag.
    #[must_use]
    pub fn merged(tokens: &[CancelToken]) -> Self {
        let mut locals = Vec::new();
        for token in tokens {
            locals.extend(token.locals.iter().cloned());
        }
        Self { locals }
    }

    pub fn cancel(&self) {
        if self.locals.is_empty() {
            GLOBAL_CANCELLED.store(true, Ordering::SeqCst);
        } else {
            for local in &self.locals {
                local.store(true, Ordering::SeqCst);
            }
        }
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        GLOBAL_CANCELLED.load(Ordering::Relaxed)
            || self
                .locals
                .iter()
                .any(|local| local.load(Ordering::Relaxed))
    }

    pub fn check(&self) -> Result<()> {
        if self.is_cancelled() {
            Err(PurgeError::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Test helper. Never called by production code paths.
    pub fn reset_global() {
        GLOBAL_CANCELLED.store(false, Ordering::SeqCst);
    }
}

/// Returns true when stdin and stdout are both terminals.
#[must_use]
pub fn is_interactive_terminal() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}
