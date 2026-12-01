mod common;

use std::time::Instant;

use purge::engine::scanner::{self, WalkOptions};
use purge::util::cancel::CancelToken;

/// Ignored by default because it creates a very large number of files and can
/// take minutes. Run explicitly:
///
/// PURGE_STRESS_FILES=1000000 cargo test --release --test stress -- --ignored --nocapture
#[test]
#[ignore = "requires a large isolated dataset; run explicitly"]
fn stress_scan_millions_of_files() {
    let count: usize = std::env::var("PURGE_STRESS_FILES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(1_000_000);
    let dirs = 1_000_usize;
    let per_dir = count.div_ceil(dirs);
    let env = common::TestEnv::new("purge-stress-");
    let root = env.home.join("Library/Caches/stress");
    std::fs::create_dir_all(&root).unwrap();
    for directory in 0..dirs {
        let path = root.join(format!("dir-{directory:04}"));
        std::fs::create_dir_all(&path).unwrap();
        for file in 0..per_dir {
            std::fs::write(path.join(format!("f-{file:05}")), b"").unwrap();
        }
    }
    let token = CancelToken::new_local();
    let started = Instant::now();
    let stats = scanner::walk(
        &[root],
        &WalkOptions {
            threads: 8,
            queue_capacity: 4096,
            ..WalkOptions::default()
        },
        &token,
        |_| {},
    );
    println!(
        "stress: files={} dirs={} errors={} elapsed_ms={}",
        stats.files_seen,
        stats.directories_seen,
        stats.errors,
        started.elapsed().as_millis()
    );
    assert!(stats.files_seen >= count as u64);
    assert!(stats.errors == 0);
}
