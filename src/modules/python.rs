use std::ffi::OsString;
use std::path::Path;

use crate::config::Config;
use crate::engine::classifier::{ArtifactRule, GroupRule, ManifestRequirement};
use crate::model::{Category, CleanTarget, RiskLevel};

pub fn rules(home: &Path, config: &Config) -> Vec<GroupRule> {
    if !config.modules.enable_python {
        return Vec::new();
    }
    let age = config.cleanup.minimum_age_days;
    let cache = home.join("Library/Caches");
    let entries = [
        ("python.pip-cache", cache.join("pip"), "pip cache"),
        ("python.pip-xdg", home.join(".cache/pip"), "pip cache"),
        ("python.uv-cache", cache.join("uv"), "uv cache"),
        ("python.uv-xdg", home.join(".cache/uv"), "uv cache"),
        ("python.pytest-cache", cache.join("pytest"), "pytest cache"),
        ("python.ruff-cache", cache.join("ruff"), "Ruff cache"),
        ("python.mypy-cache", cache.join("mypy"), "mypy cache"),
    ];
    entries
        .into_iter()
        .map(|(id, root, description)| GroupRule {
            id: id.into(),
            module: "python.cache".into(),
            target: CleanTarget::Python,
            category: Category::Developer,
            root,
            depth: 0,
            risk: RiskLevel::Safe,
            min_age_days: age,
            confidence: 84,
            reason: format!("{description} can be regenerated"),
            recommended_action: "Quarantine; Python tooling recreates the cache".into(),
            process_checks: vec!["python", "python3", "uv", "pip"],
            manifest: None,
            leftover: false,
        })
        .collect()
}

pub fn artifacts(_config: &Config) -> Vec<ArtifactRule> {
    vec![
        ArtifactRule {
            id: "python.pycache".into(),
            module: "python.pycache".into(),
            target: CleanTarget::Python,
            dir_name: OsString::from("__pycache__"),
            risk: RiskLevel::Safe,
            min_age_days: 7,
            confidence: 82,
            reason: "Compiled Python bytecode; regenerated automatically".into(),
            recommended_action: "Quarantine; Python recreates bytecode".into(),
            process_checks: Vec::new(),
            manifest: None,
        },
        ArtifactRule {
            id: "python.venv".into(),
            module: "python.venv".into(),
            target: CleanTarget::Python,
            dir_name: OsString::from(".venv"),
            risk: RiskLevel::Review,
            min_age_days: 30,
            confidence: 30,
            reason: "Virtual environment; may contain locally modified dependencies".into(),
            recommended_action: "Review the project before removing; recreate with the lockfile"
                .into(),
            process_checks: Vec::new(),
            manifest: Some(ManifestRequirement::UnitOrParentAny {
                unit_file: "pyvenv.cfg",
                parent_any: &["pyproject.toml", "requirements.txt", "setup.py", "Pipfile"],
            }),
        },
        ArtifactRule {
            id: "python.venv-generic".into(),
            module: "python.venv".into(),
            target: CleanTarget::Python,
            dir_name: OsString::from("venv"),
            risk: RiskLevel::Review,
            min_age_days: 30,
            confidence: 30,
            reason: "Virtual environment; may contain locally modified dependencies".into(),
            recommended_action: "Review the project before removing; recreate with the lockfile"
                .into(),
            process_checks: Vec::new(),
            manifest: Some(ManifestRequirement::UnitOrParentAny {
                unit_file: "pyvenv.cfg",
                parent_any: &["pyproject.toml", "requirements.txt", "setup.py", "Pipfile"],
            }),
        },
        ArtifactRule {
            id: "python.pytest-project".into(),
            module: "python.pytest".into(),
            target: CleanTarget::Python,
            dir_name: OsString::from(".pytest_cache"),
            risk: RiskLevel::Safe,
            min_age_days: 7,
            confidence: 80,
            reason: "pytest cache; regenerated automatically".into(),
            recommended_action: "Quarantine".into(),
            process_checks: Vec::new(),
            manifest: Some(ManifestRequirement::ParentAny(&[
                "pyproject.toml",
                "setup.py",
                "setup.cfg",
                "tox.ini",
                "requirements.txt",
            ])),
        },
        ArtifactRule {
            id: "python.mypy-project".into(),
            module: "python.mypy".into(),
            target: CleanTarget::Python,
            dir_name: OsString::from(".mypy_cache"),
            risk: RiskLevel::Safe,
            min_age_days: 7,
            confidence: 78,
            reason: "mypy cache; regenerated automatically".into(),
            recommended_action: "Quarantine".into(),
            process_checks: Vec::new(),
            manifest: Some(ManifestRequirement::ParentAny(&[
                "pyproject.toml",
                "setup.py",
                "setup.cfg",
                "requirements.txt",
            ])),
        },
        ArtifactRule {
            id: "python.ruff-project".into(),
            module: "python.ruff".into(),
            target: CleanTarget::Python,
            dir_name: OsString::from(".ruff_cache"),
            risk: RiskLevel::Safe,
            min_age_days: 7,
            confidence: 78,
            reason: "Ruff cache; regenerated automatically".into(),
            recommended_action: "Quarantine".into(),
            process_checks: Vec::new(),
            manifest: Some(ManifestRequirement::ParentAny(&[
                "pyproject.toml",
                "setup.py",
                "requirements.txt",
            ])),
        },
    ]
}
