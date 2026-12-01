use std::path::PathBuf;
use std::sync::OnceLock;

use criterion::{Criterion, criterion_group, criterion_main};
use purge::engine::scanner::{self, WalkOptions};
use purge::util::cancel::CancelToken;
use tempfile::TempDir;

fn dataset() -> &'static (TempDir, PathBuf) {
    static DATASET: OnceLock<(TempDir, PathBuf)> = OnceLock::new();
    DATASET.get_or_init(|| {
        let temp = tempfile::Builder::new()
            .prefix("purge-bench-")
            .tempdir_in("/private/tmp")
            .expect("create benchmark directory");
        let root = temp.path().join("tree");
        for directory in 0..100 {
            let directory_path = root.join(format!("dir-{directory:03}"));
            std::fs::create_dir_all(&directory_path).unwrap();
            for file in 0..200 {
                std::fs::write(
                    directory_path.join(format!("file-{file:03}.bin")),
                    vec![0_u8; 1024],
                )
                .unwrap();
            }
        }
        (temp, root)
    })
}

fn bench_walk(criterion: &mut Criterion) {
    let (_, root) = dataset();
    let options = WalkOptions {
        threads: 8,
        queue_capacity: 1024,
        ..WalkOptions::default()
    };
    criterion.bench_function("metadata_walk_20k_files", |bencher| {
        bencher.iter(|| {
            let token = CancelToken::new_local();
            let stats = scanner::walk(std::slice::from_ref(root), &options, &token, |event| {
                std::hint::black_box(&event);
            });
            std::hint::black_box(stats)
        });
    });
}

criterion_group!(benches, bench_walk);
criterion_main!(benches);
