mod common;

use std::path::{Path, PathBuf};

use common::TestEnv;
use purge::config::Config;
use purge::engine::classifier::Candidate;
use purge::engine::cleaner::{self, CleanOptions};
use purge::engine::{self, ScanRequest};
use purge::model::{Category, CleanTarget, FileIdentity, RiskLevel};
use purge::safety::policy::SafetyPolicy;
use purge::util::cancel::CancelToken;

fn scan_caches(env: &TestEnv) -> (Vec<Candidate>, Vec<PathBuf>) {
    let config = Config::default();
    let paths = env.app_paths();
    paths.ensure_layout().unwrap();
    let mut progress = |_entry: &purge::engine::scanner::WalkEntry| {};
    let mut request = ScanRequest {
        paths: &paths,
        config: &config,
        targets: vec![CleanTarget::Caches],
        deep: false,
        profile: purge::config::Profile::Eco,
        cancel: CancelToken::new_local(),
        progress: &mut progress,
    };
    let output = engine::run(&mut request).unwrap();
    (output.report.candidates, output.allowed_roots)
}

fn clean(env: &TestEnv, candidates: &[Candidate], allowed: &[PathBuf]) -> cleaner::CleanOutcome {
    let config = Config::default();
    let paths = env.app_paths();
    let policy = SafetyPolicy::new(env.home.clone(), &config);
    let mut progress = |_update: &cleaner::CleanProgress| {};
    cleaner::execute(
        &paths,
        &config,
        &policy,
        candidates,
        allowed,
        &CleanOptions {
            dry_run: false,
            permanent: false,
            deep: false,
            target_label: Some("test".into()),
        },
        &CancelToken::new_local(),
        &mut progress,
    )
    .unwrap()
}

fn old_cache(env: &TestEnv, name: &str) -> PathBuf {
    let cache = env.cache_dir(name);
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join("payload.bin"), b"payload").unwrap();
    env.age_tree(&cache, 10);
    cache
}

#[test]
fn changed_identity_is_rejected_after_scan() {
    let env = TestEnv::new("purge-race-");
    let cache = old_cache(&env, "com.example.race");
    let (candidates, allowed) = scan_caches(&env);
    let target = candidates
        .iter()
        .find(|candidate| candidate.path == cache)
        .expect("cache candidate")
        .clone();

    std::fs::remove_dir_all(&cache).unwrap();
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join("new.bin"), b"different").unwrap();

    let outcome = clean(&env, &[target], &allowed);
    assert_eq!(outcome.cleaned, 0);
    assert!(cache.join("new.bin").exists());
    assert!(outcome.failed + outcome.skipped >= 1);
}

#[test]
fn symlink_attack_is_rejected_and_target_untouched() {
    let env = TestEnv::new("purge-symlink-");
    let documents = env.home.join("Documents");
    std::fs::create_dir_all(&documents).unwrap();
    let protected = documents.join("private.txt");
    std::fs::write(&protected, b"do not touch").unwrap();
    let cache = old_cache(&env, "com.example.symlink");
    let (candidates, allowed) = scan_caches(&env);
    let target = candidates
        .iter()
        .find(|candidate| candidate.path == cache)
        .expect("cache candidate")
        .clone();

    std::fs::remove_dir_all(&cache).unwrap();
    std::os::unix::fs::symlink(&documents, &cache).unwrap();

    let outcome = clean(&env, &[target], &allowed);
    assert_eq!(outcome.cleaned, 0);
    assert_eq!(std::fs::read(&protected).unwrap(), b"do not touch");
    assert!(cache.symlink_metadata().unwrap().file_type().is_symlink());
}

#[test]
fn open_file_is_not_quarantined() {
    let env = TestEnv::new("purge-open-");
    let cache = old_cache(&env, "com.example.open");
    let open_file = std::fs::File::open(cache.join("payload.bin")).unwrap();
    let (candidates, allowed) = scan_caches(&env);
    let target = candidates
        .iter()
        .find(|candidate| candidate.path == cache)
        .expect("cache candidate")
        .clone();
    let outcome = clean(&env, &[target], &allowed);
    assert_eq!(outcome.cleaned, 0, "open files must not be quarantined");
    assert!(cache.exists());
    drop(open_file);
}

#[test]
fn protected_document_candidate_is_never_removed() {
    let env = TestEnv::new("purge-doc-");
    let documents = env.home.join("Documents");
    std::fs::create_dir_all(&documents).unwrap();
    let file = documents.join("note.txt");
    std::fs::write(&file, b"private").unwrap();
    let metadata = std::fs::symlink_metadata(&file).unwrap();
    let candidate = Candidate {
        id: "doc".into(),
        path: file.clone(),
        category: Category::Caches,
        target: CleanTarget::Caches,
        module: "test".into(),
        logical_size: 7,
        allocated_size: 4096,
        last_modified: "now".into(),
        owner: "test".into(),
        risk_level: RiskLevel::Safe,
        confidence: 90,
        reason: "attempt".into(),
        rule_id: "test".into(),
        recommended_action: "none".into(),
        is_dir: false,
        item_count: 1,
        evidence: vec![],
        identity: FileIdentity::from_metadata(&metadata),
    };
    let allowed = vec![env.home.join("Library/Caches")];
    let outcome = clean(&env, &[candidate], &allowed);
    assert_eq!(outcome.cleaned, 0);
    assert!(file.exists());
}

#[test]
fn quarantine_missing_payload_is_reconciled_by_empty() {
    let env = TestEnv::new("purge-reconcile-");
    let cache = old_cache(&env, "com.example.reconcile");
    let (candidates, allowed) = scan_caches(&env);
    let target = candidates
        .iter()
        .find(|candidate| candidate.path == cache)
        .expect("cache candidate")
        .clone();
    let outcome = clean(&env, &[target], &allowed);
    assert_eq!(outcome.quarantined, 1);

    let paths = env.app_paths();
    let history = purge::storage::History::open(&paths.db_file).unwrap();
    let record = history
        .list_quarantine(Some(purge::storage::history::QuarantineStatus::Quarantined))
        .unwrap()
        .into_iter()
        .next()
        .expect("quarantined record");
    let payload = paths.quarantine_item_dir(&record.id).join("payload");
    std::fs::remove_dir_all(&payload).unwrap();

    let config = Config::default();
    let policy = SafetyPolicy::new(env.home.clone(), &config);
    let engine = purge::safety::QuarantineEngine::new(&paths, &history, &policy, &config);
    let report = engine.empty().unwrap();
    assert_eq!(report.removed_items, 1);
    assert!(report.failed.is_empty());
}

#[test]
fn cloud_paths_are_protected() {
    let env = TestEnv::new("purge-cloud-");
    let cloud = env.home.join("Library/CloudStorage/OneDrive/file");
    std::fs::create_dir_all(cloud.parent().unwrap()).unwrap();
    std::fs::write(&cloud, b"cloud").unwrap();
    let config = Config::default();
    let policy = SafetyPolicy::new(env.home.clone(), &config);
    assert!(
        policy
            .validate_clean_target(&cloud, &[env.home.join("Library")])
            .is_err()
    );
    assert!(Path::new("/System/Library/CoreServices").exists());
}

#[test]
fn interrupted_pending_quarantine_is_recovered() {
    let env = TestEnv::new("purge-recover-");
    let cache = old_cache(&env, "com.example.recover");
    let (candidates, allowed) = scan_caches(&env);
    let target = candidates
        .iter()
        .find(|candidate| candidate.path == cache)
        .expect("cache candidate")
        .clone();
    let outcome = clean(&env, &[target], &allowed);
    assert_eq!(outcome.quarantined, 1);

    let paths = env.app_paths();
    let history = purge::storage::History::open(&paths.db_file).unwrap();
    let record = history
        .list_quarantine(Some(purge::storage::history::QuarantineStatus::Quarantined))
        .unwrap()
        .into_iter()
        .next()
        .expect("quarantined record");
    history
        .set_quarantine_status(
            &record.id,
            purge::storage::history::QuarantineStatus::Pending,
            Some("simulated interruption"),
        )
        .unwrap();
    let config = Config::default();
    let policy = SafetyPolicy::new(env.home.clone(), &config);
    let engine = purge::safety::QuarantineEngine::new(&paths, &history, &policy, &config);
    assert_eq!(engine.recover_pending().unwrap(), 1);
    let recovered = history.get_quarantine(&record.id).unwrap().unwrap();
    assert_eq!(
        recovered.status,
        purge::storage::history::QuarantineStatus::Quarantined
    );
}

#[test]
fn cancelled_cleanup_stops_between_atomic_items() {
    let env = TestEnv::new("purge-cancel-clean-");
    for index in 0..3 {
        old_cache(&env, &format!("com.example.cancel{index}"));
    }
    let (candidates, allowed) = scan_caches(&env);
    let mut selected: Vec<_> = candidates
        .into_iter()
        .filter(|candidate| {
            candidate
                .path
                .as_os_str()
                .to_string_lossy()
                .contains("com.example.cancel")
        })
        .collect();
    selected.sort_by(|left, right| left.path.cmp(&right.path));
    assert_eq!(selected.len(), 3);

    let config = Config::default();
    let paths = env.app_paths();
    let policy = SafetyPolicy::new(env.home.clone(), &config);
    let cancel = CancelToken::new_local();
    let cancel_in_callback = cancel.clone();
    let mut progress = |update: &cleaner::CleanProgress| {
        if update.index == 2 {
            cancel_in_callback.cancel();
        }
    };
    let outcome = cleaner::execute(
        &paths,
        &config,
        &policy,
        &selected,
        &allowed,
        &CleanOptions {
            dry_run: false,
            permanent: false,
            deep: false,
            target_label: Some("test".into()),
        },
        &cancel,
        &mut progress,
    )
    .unwrap();
    assert!(outcome.cancelled);
    assert_eq!(outcome.cleaned, 1);
    assert_eq!(outcome.skipped, 2);
}
