mod common;

use std::path::Path;

use common::{TestEnv, find_candidate};

#[test]
fn scan_reports_real_cache_candidates_and_hardlinks() {
    let env = TestEnv::new("purge-scan-");
    let cache = env.cache_dir("com.example.old");
    std::fs::create_dir_all(&cache).unwrap();
    let file = cache.join("payload.bin");
    std::fs::write(&file, vec![7_u8; 4096]).unwrap();
    std::fs::hard_link(&file, cache.join("hardlink.bin")).unwrap();
    env.age_tree(&cache, 10);

    let report = env.json(&["scan", "--json"]);
    let candidate = find_candidate(&report, &cache).expect("old cache candidate");
    assert_eq!(candidate["risk_level"], "SAFE");
    assert_eq!(candidate["module"], "system.cache");
    assert!(
        candidate["logical_size"].as_u64().unwrap() < 8192,
        "hard-linked content must not be counted twice"
    );
    assert!(report["summary"]["safe_items"].as_u64().unwrap() >= 1);
    assert!(env.data.join("last_scan.json").exists());
}

#[test]
fn scan_deep_detects_review_node_modules_but_default_scan_does_not() {
    let env = TestEnv::new("purge-node-");
    let project = env.home.join("Developer/demo");
    std::fs::create_dir_all(project.join("node_modules/pkg")).unwrap();
    std::fs::write(project.join("package.json"), b"{\"name\":\"demo\"}").unwrap();
    std::fs::write(
        project.join("node_modules/pkg/index.js"),
        b"module.exports=1",
    )
    .unwrap();
    env.age_tree(&project, 40);

    let default = env.json(&["scan", "--json"]);
    assert!(find_candidate(&default, &project.join("node_modules")).is_none());
    let deep = env.json(&["scan", "--deep", "--json"]);
    let candidate =
        find_candidate(&deep, &project.join("node_modules")).expect("node_modules candidate");
    assert_eq!(candidate["risk_level"], "REVIEW");
    assert_eq!(candidate["module"], "node.modules");
    assert!(
        candidate["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|evidence| evidence
                .as_str()
                .unwrap_or_default()
                .contains("rule: node.modules"))
    );
}

#[test]
fn dry_run_and_actual_clean_quarantine_restore_and_empty() {
    let env = TestEnv::new("purge-clean-");
    let cache = env.cache_dir("com.example.clean");
    std::fs::create_dir_all(&cache).unwrap();
    let file = cache.join("cache.bin");
    std::fs::write(&file, b"cache payload").unwrap();
    env.age_tree(&cache, 10);

    let dry = env.json(&["clean", "caches", "--dry-run", "--json"]);
    assert_eq!(dry["selected"], 1);
    assert!(file.exists(), "dry-run must not modify files");

    let clean = env.json(&["clean", "caches", "--yes", "--json"]);
    assert_eq!(clean["outcome"]["quarantined"], 1);
    assert_eq!(clean["outcome"]["freed_bytes"], 0);
    assert!(!cache.exists());

    let items = env.json(&["quarantine", "list", "--json"]);
    let id = items[0]["id"].as_str().unwrap().to_string();
    let report = env.json(&["report", "--format", "json"]);
    assert!(
        report["operations_since_scan"]
            .as_array()
            .unwrap()
            .iter()
            .any(|operation| operation["kind"] == "clean"
                && operation["quarantined_bytes"].as_u64().unwrap() > 0)
    );

    // Restore with a conflicting file present: never overwrite.
    std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
    std::fs::write(&cache, b"conflict").unwrap();
    let conflict = env.output(&["restore", &id, "--json"]);
    assert!(!conflict.status.success());
    assert_eq!(std::fs::read(&cache).unwrap(), b"conflict");
    std::fs::remove_file(&cache).unwrap();

    let restored = env.json(&["restore", &id, "--json"]);
    assert_eq!(restored["restored"], 1);
    assert_eq!(std::fs::read(&file).unwrap(), b"cache payload");

    let empty = env.json(&["quarantine", "--empty", "--yes", "--json"]);
    assert_eq!(empty["removed_items"], 0);
}

#[test]
fn clean_never_selects_protected_documents() {
    let env = TestEnv::new("purge-protected-");
    let documents = env.home.join("Documents");
    std::fs::create_dir_all(&documents).unwrap();
    std::fs::write(documents.join("notes.txt"), b"private").unwrap();
    let output = env.output(&["clean", "caches", "--yes", "--json"]);
    assert!(output.status.success());
    assert!(documents.join("notes.txt").exists());
    assert_eq!(
        std::fs::read(documents.join("notes.txt")).unwrap(),
        b"private"
    );
}

#[test]
fn unicode_cache_paths_are_safe_under_quarantine_and_restore() {
    let env = TestEnv::new("purge-unicode-");
    let cache = env.cache_dir("com.example.unicode");
    std::fs::create_dir_all(&cache).unwrap();
    let file = cache.join("资料-🙂.bin");
    std::fs::write(&file, b"payload").unwrap();
    env.age_tree(&cache, 10);

    let scan = env.json(&["scan", "--json"]);
    let _candidate = find_candidate(&scan, &cache).expect("cache candidate");

    let clean = env.json(&["clean", "caches", "--yes", "--json"]);
    assert_eq!(clean["outcome"]["quarantined"], 1);
    assert!(!file.exists());
    let items = env.json(&["quarantine", "list", "--json"]);
    let id = items[0]["id"].as_str().unwrap();
    let restored = env.json(&["restore", id, "--json"]);
    assert_eq!(restored["restored"], 1);
    assert_eq!(std::fs::read(&file).unwrap(), b"payload");
}

#[test]
fn deep_clean_is_required_for_review_items() {
    let env = TestEnv::new("purge-review-");
    let project = env.home.join("Developer/demo");
    std::fs::create_dir_all(project.join("node_modules")).unwrap();
    std::fs::write(project.join("package.json"), b"{}").unwrap();
    std::fs::write(project.join("node_modules/index.js"), b"x").unwrap();
    env.age_tree(&project, 40);

    let clean = env.json(&["clean", "node", "--yes", "--json"]);
    assert_eq!(clean["outcome"]["quarantined"], 0);
    assert!(project.join("node_modules").exists());

    let deep = env.json(&["clean", "node", "--deep", "--yes", "--json"]);
    assert_eq!(deep["outcome"]["quarantined"], 1);
    assert!(!project.join("node_modules").exists());
}

#[test]
fn invalid_config_is_rejected_and_doctor_reports_it() {
    let env = TestEnv::new("purge-config-");
    std::fs::write(env.config.join("config.toml"), b"not = [valid").unwrap();
    let output = env.output(&["scan", "--json"]);
    assert_eq!(output.status.code(), Some(2));
    let doctor = env.output(&["doctor", "--json"]);
    assert!(!doctor.status.success());
    let report: serde_json::Value = serde_json::from_slice(&doctor.stdout).unwrap();
    assert!(report["config_error"].as_str().is_some());
    assert_eq!(report["ok"], false);
}

#[test]
fn quarantine_empty_is_permanent_and_records_space() {
    let env = TestEnv::new("purge-empty-");
    let cache = env.cache_dir("com.example.empty");
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join("file"), vec![1_u8; 8192]).unwrap();
    env.age_tree(&cache, 10);
    env.json(&["clean", "caches", "--yes", "--json"]);
    let empty = env.json(&["quarantine", "--empty", "--yes", "--json"]);
    assert_eq!(empty["removed_items"], 1);
    assert!(empty["allocated_bytes_freed"].as_u64().unwrap() >= 4096);
    assert!(
        !env.data
            .join("Quarantine/items")
            .read_dir()
            .unwrap()
            .next()
            .is_some()
    );
}

#[test]
fn large_and_stale_finders_are_read_only() {
    let env = TestEnv::new("purge-find-");
    let file = env.home.join("large.bin");
    std::fs::write(&file, vec![3_u8; 2 * 1024 * 1024]).unwrap();
    env.age_tree(&env.home, 200);
    let large = env.json(&[
        "find",
        "large",
        "--min-size",
        "1MB",
        "--path",
        env.home.to_str().unwrap(),
        "--json",
    ]);
    assert!(large["matches"].as_array().unwrap().iter().any(|item| {
        item["path"]
            .as_str()
            .unwrap_or_default()
            .ends_with("large.bin")
    }));
    let stale = env.json(&[
        "find",
        "stale",
        "--days",
        "90",
        "--path",
        env.home.to_str().unwrap(),
        "--json",
    ]);
    assert!(stale["matches"].as_array().unwrap().iter().any(|item| {
        item["path"]
            .as_str()
            .unwrap_or_default()
            .ends_with("large.bin")
    }));
    assert!(file.exists());
}

#[test]
fn incomplete_download_detection_is_read_only() {
    let env = TestEnv::new("purge-downloads-");
    let downloads = env.home.join("Downloads");
    std::fs::create_dir_all(&downloads).unwrap();
    let partial = downloads.join("movie.mp4.download");
    std::fs::write(&partial, b"partial").unwrap();
    env.age_tree(&downloads, 90);
    let report = env.json(&[
        "find",
        "incomplete",
        "--path",
        downloads.to_str().unwrap(),
        "--days",
        "30",
        "--json",
    ]);
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    assert!(partial.exists());
}

#[test]
fn duplicate_finder_does_not_treat_hardlinks_as_copies() {
    let env = TestEnv::new("purge-dupes-");
    let dir = env.home.join("files");
    std::fs::create_dir_all(&dir).unwrap();
    let a = dir.join("a.bin");
    std::fs::write(&a, vec![9_u8; 4096]).unwrap();
    std::fs::hard_link(&a, dir.join("b.bin")).unwrap();
    std::fs::write(dir.join("c.bin"), vec![9_u8; 4096]).unwrap();
    let report = env.json(&[
        "find",
        "duplicates",
        "--path",
        dir.to_str().unwrap(),
        "--min-size",
        "1KB",
        "--json",
    ]);
    assert_eq!(report["groups"].as_array().unwrap().len(), 1);
    let group = &report["groups"][0];
    assert_eq!(group["copies"].as_u64().unwrap(), 2);
    assert_eq!(group["paths"].as_array().unwrap().len(), 2);
}

#[test]
fn path_is_not_reported_by_unrelated_prefix() {
    assert!(Path::new("/Users/a/Library/Caches/x").starts_with("/Users/a/Library/Caches"));
}

#[test]
fn leftovers_correlate_with_installed_apps_and_processes() {
    let env = TestEnv::new("purge-leftovers-");
    let app = env.home.join("Applications/Installed.app/Contents");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(
        app.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.installed.app</string>
<key>CFBundleName</key><string>Installed</string>
<key>CFBundleDisplayName</key><string>Installed</string>
</dict></plist>"#,
    )
    .unwrap();
    let support = env.home.join("Library/Application Support");
    std::fs::create_dir_all(support.join("com.installed.app")).unwrap();
    std::fs::write(support.join("com.installed.app/data"), b"keep").unwrap();
    std::fs::create_dir_all(support.join("com.removed.thing")).unwrap();
    std::fs::write(support.join("com.removed.thing/data"), b"review").unwrap();
    env.age_tree(&support, 200);

    let report = env.json(&["scan", "--json"]);
    let installed = support.join("com.installed.app");
    let removed = support.join("com.removed.thing");
    assert!(find_candidate(&report, &installed).is_none());
    let candidate = find_candidate(&report, &removed).expect("removed app leftover");
    assert_eq!(candidate["risk_level"], "REVIEW");
    assert_eq!(candidate["category"], "application_leftovers");
}

#[test]
fn configuration_cannot_weaken_fundamental_safety() {
    let env = TestEnv::new("purge-invariants-");
    std::fs::write(
        env.config.join("config.toml"),
        r#"
[general]
telemetry = true
[scanner]
follow_symlinks = true
[safety]
allow_unknown_paths = true
protect_cloud_storage = false
protect_active_applications = false
[cleanup]
require_confirmation = false
minimum_age_days = 0
[quarantine]
automatic_permanent_deletion = true
"#,
    )
    .unwrap();
    let output = env.output(&["config", "validate"]);
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("telemetry"));
    assert!(stderr.contains("follow_symlinks"));

    let show = env.output(&["config", "show"]);
    assert!(show.status.success());
    let stdout = String::from_utf8_lossy(&show.stdout);
    assert!(stdout.contains("telemetry = false"));
    assert!(stdout.contains("follow_symlinks = false"));
    assert!(stdout.contains("allow_unknown_paths = false"));
    assert!(stdout.contains("protect_cloud_storage = true"));
    assert!(stdout.contains("automatic_permanent_deletion = false"));
    assert!(stdout.contains("minimum_age_days = 1"));
}

#[test]
fn custom_exclusions_narrow_scan_without_weakening_safety() {
    let env = TestEnv::new("purge-exclusion-");
    let excluded = env.cache_dir("com.example.excluded");
    let included = env.cache_dir("com.example.included");
    for path in [&excluded, &included] {
        std::fs::create_dir_all(path).unwrap();
        std::fs::write(path.join("file"), b"x").unwrap();
        env.age_tree(path, 10);
    }
    std::fs::write(
        env.config.join("config.toml"),
        format!("[safety]\nexcluded_paths = [\"{}\"]\n", excluded.display()),
    )
    .unwrap();
    let report = env.json(&["scan", "--json"]);
    assert!(find_candidate(&report, &excluded).is_none());
    assert!(find_candidate(&report, &included).is_some());
}
