use std::path::{Path, PathBuf};
use std::str::FromStr;

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::error::{IoContext, PurgeError, Result};
use crate::storage::AppPaths;
use crate::util::fs::atomic_write;
use crate::util::path::normalize_lexically;

pub const CONFIG_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum, Default)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Eco,
    #[default]
    Balanced,
    Performance,
}

impl Profile {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Eco => "eco",
            Self::Balanced => "balanced",
            Self::Performance => "performance",
        }
    }

    #[must_use]
    pub fn threads(self, configured_max: Option<usize>) -> usize {
        let cpus = std::thread::available_parallelism().map_or(4, |n| n.get());
        let profile_threads = match self {
            Self::Eco => (cpus / 4).max(1),
            Self::Balanced => (cpus / 2).max(2),
            Self::Performance => cpus.max(2),
        };
        let requested = configured_max.unwrap_or(profile_threads);
        requested.clamp(1, 32).min(cpus.max(1))
    }

    #[must_use]
    pub fn queue_capacity(self) -> usize {
        match self {
            Self::Eco => 256,
            Self::Balanced => 1024,
            Self::Performance => 4096,
        }
    }

    #[must_use]
    pub fn hashing_threads(self) -> usize {
        self.threads(None).max(1)
    }
}

impl std::fmt::Display for Profile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.label())
    }
}

impl FromStr for Profile {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "eco" => Ok(Self::Eco),
            "balanced" => Ok(Self::Balanced),
            "performance" => Ok(Self::Performance),
            other => Err(format!("unknown profile {other}")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub config_version: u32,
    pub general: GeneralConfig,
    pub scanner: ScannerConfig,
    pub cleanup: CleanupConfig,
    pub safety: SafetyConfig,
    pub quarantine: QuarantineConfig,
    pub modules: ModulesConfig,
    pub reporting: ReportingConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            config_version: CONFIG_VERSION,
            general: GeneralConfig::default(),
            scanner: ScannerConfig::default(),
            cleanup: CleanupConfig::default(),
            safety: SafetyConfig::default(),
            quarantine: QuarantineConfig::default(),
            modules: ModulesConfig::default(),
            reporting: ReportingConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeneralConfig {
    pub profile: Profile,
    /// Accepted for compatibility but always forced to false. Purge has no telemetry.
    pub telemetry: bool,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            profile: Profile::Balanced,
            telemetry: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScannerConfig {
    pub max_threads: Option<usize>,
    /// Reserved for compatibility. Symlink following is never enabled for cleaning.
    pub follow_symlinks: bool,
    pub scan_external_volumes: bool,
    /// Reserved. Incremental results are never trusted for destructive plans.
    pub incremental: bool,
    pub include_hidden: bool,
}

impl Default for ScannerConfig {
    fn default() -> Self {
        Self {
            max_threads: None,
            follow_symlinks: false,
            scan_external_volumes: false,
            incremental: false,
            include_hidden: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CleanupConfig {
    pub require_confirmation: bool,
    pub minimum_age_days: u64,
}

impl Default for CleanupConfig {
    fn default() -> Self {
        Self {
            require_confirmation: true,
            minimum_age_days: 7,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SafetyConfig {
    pub protect_cloud_storage: bool,
    pub protect_active_applications: bool,
    /// Accepted for compatibility, forced to false. Unknown paths are never
    /// eligible for automatic cleanup.
    pub allow_unknown_paths: bool,
    pub excluded_paths: Vec<String>,
    pub custom_review_paths: Vec<CustomReviewPath>,
}

impl Default for SafetyConfig {
    fn default() -> Self {
        Self {
            protect_cloud_storage: true,
            protect_active_applications: true,
            allow_unknown_paths: false,
            excluded_paths: Vec::new(),
            custom_review_paths: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomReviewPath {
    pub path: String,
    pub reason: String,
    #[serde(default = "default_min_age")]
    pub minimum_age_days: u64,
}

const fn default_min_age() -> u64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct QuarantineConfig {
    pub enabled: bool,
    pub retention_days: u64,
    /// Forced to false. Permanent deletion is always an explicit command.
    pub automatic_permanent_deletion: bool,
    pub max_size_bytes: u64,
}

impl Default for QuarantineConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            retention_days: 14,
            automatic_permanent_deletion: false,
            max_size_bytes: 100 * 1024 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModulesConfig {
    pub developer_roots: Vec<String>,
    pub extra_developer_roots: Vec<String>,
    pub enable_node: bool,
    pub enable_python: bool,
    pub enable_rust: bool,
    pub enable_gradle: bool,
    pub enable_homebrew: bool,
    pub enable_docker: bool,
}

impl Default for ModulesConfig {
    fn default() -> Self {
        Self {
            developer_roots: Vec::new(),
            extra_developer_roots: Vec::new(),
            enable_node: true,
            enable_python: true,
            enable_rust: true,
            enable_gradle: true,
            enable_homebrew: true,
            enable_docker: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReportingConfig {
    pub include_paths: bool,
    pub max_candidates: usize,
}

impl Default for ReportingConfig {
    fn default() -> Self {
        Self {
            include_paths: true,
            max_candidates: 5000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: Config,
    pub warnings: Vec<String>,
    pub existed: bool,
}

impl Config {
    pub fn load(paths: &AppPaths) -> Result<LoadedConfig> {
        if !paths.config_file.exists() {
            return Ok(LoadedConfig {
                config: Self::default(),
                warnings: Vec::new(),
                existed: false,
            });
        }
        let contents = std::fs::read_to_string(&paths.config_file)
            .io_context(&paths.config_file)
            .map_err(|error| PurgeError::Config(error.to_string()))?;
        let mut config: Self = toml::from_str(&contents).map_err(|error| {
            PurgeError::Config(format!("{}: {error}", paths.config_file.display()))
        })?;
        let warnings = config.enforce_safety_invariants();
        Ok(LoadedConfig {
            config,
            warnings,
            existed: true,
        })
    }

    /// Enforces non-negotiable safety properties. Returns warnings for every
    /// value that was raised in the user's file but cannot weaken policy.
    pub fn enforce_safety_invariants(&mut self) -> Vec<String> {
        let mut warnings = Vec::new();
        if self.config_version > CONFIG_VERSION {
            warnings.push(format!(
                "config_version {} is newer than this build ({}); unknown settings were ignored where possible",
                self.config_version, CONFIG_VERSION
            ));
        }
        if self.general.telemetry {
            self.general.telemetry = false;
            warnings.push("telemetry is not implemented and was forced off".into());
        }
        if self.scanner.follow_symlinks {
            self.scanner.follow_symlinks = false;
            warnings.push(
                "follow_symlinks is never enabled; scanning and cleaning are link-safe".into(),
            );
        }
        if self.safety.allow_unknown_paths {
            self.safety.allow_unknown_paths = false;
            warnings.push(
                "allow_unknown_paths cannot be enabled; unknown paths are never auto-cleaned"
                    .into(),
            );
        }
        if !self.safety.protect_cloud_storage {
            self.safety.protect_cloud_storage = true;
            warnings.push("protect_cloud_storage cannot be disabled".into());
        }
        if !self.safety.protect_active_applications {
            self.safety.protect_active_applications = true;
            warnings.push("protect_active_applications cannot be disabled".into());
        }
        if !self.cleanup.require_confirmation {
            self.cleanup.require_confirmation = true;
            warnings.push("destructive operations always require confirmation".into());
        }
        if self.quarantine.automatic_permanent_deletion {
            self.quarantine.automatic_permanent_deletion = false;
            warnings
                .push("automatic permanent deletion is not implemented and was forced off".into());
        }
        if self.cleanup.minimum_age_days == 0 {
            self.cleanup.minimum_age_days = 1;
            warnings.push("minimum_age_days was raised to 1 for SAFE candidates".into());
        }
        if self.cleanup.minimum_age_days > 3650 {
            self.cleanup.minimum_age_days = 3650;
            warnings.push("minimum_age_days clamped to 3650".into());
        }
        if let Some(max_threads) = self.scanner.max_threads {
            let clamped = max_threads.clamp(1, 32);
            if clamped != max_threads {
                self.scanner.max_threads = Some(clamped);
                warnings.push(format!("scanner.max_threads clamped to {clamped}"));
            }
        }
        if self.quarantine.retention_days == 0 {
            self.quarantine.retention_days = 1;
            warnings.push("quarantine.retention_days raised to 1".into());
        }
        if self.quarantine.max_size_bytes < 1024 * 1024 {
            self.quarantine.max_size_bytes = 1024 * 1024;
            warnings.push("quarantine.max_size_bytes raised to 1 MB".into());
        }
        for rule in &mut self.safety.custom_review_paths {
            rule.minimum_age_days = rule.minimum_age_days.max(1);
        }
        warnings
    }

    #[must_use]
    pub fn profile(&self) -> Profile {
        self.general.profile
    }

    pub fn effective_profile(&self, override_profile: Option<Profile>) -> Profile {
        override_profile.unwrap_or(self.general.profile)
    }

    pub fn save_template(paths: &AppPaths) -> Result<()> {
        paths.ensure_config_dir()?;
        let template = toml::to_string_pretty(&Config::default())
            .map_err(|error| PurgeError::Config(error.to_string()))?;
        let body = format!(
            "# Purge configuration\n# Safety invariants cannot be weakened in this file.\n# Paths use ~ for the current user.\n{template}"
        );
        atomic_write(&paths.config_file, body.as_bytes())
    }

    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|error| PurgeError::Config(error.to_string()))
    }

    #[must_use]
    pub fn developer_roots(&self, home: &Path) -> Vec<PathBuf> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        let configured = self
            .modules
            .developer_roots
            .iter()
            .chain(self.modules.extra_developer_roots.iter());
        for value in configured {
            let path = if let Some(stripped) = value.strip_prefix("~/") {
                home.join(stripped)
            } else if Path::new(value).is_absolute() {
                PathBuf::from(value)
            } else {
                home.join(value)
            };
            candidates.push(normalize_lexically(&path));
        }
        if candidates.is_empty() {
            for relative in ["Developer", "Projects", "Code", "src", "dev", "workspace"] {
                let path = home.join(relative);
                if path.is_dir() {
                    candidates.push(path);
                }
            }
            let cwd = std::env::current_dir().unwrap_or_else(|_| home.to_path_buf());
            if cwd.starts_with(home) && cwd != home {
                candidates.push(cwd);
            }
        }
        let mut deduped = Vec::new();
        for path in candidates {
            let normalized = normalize_lexically(&path);
            let exists = normalized.is_dir();
            if exists
                && !deduped
                    .iter()
                    .any(|existing: &PathBuf| normalized.starts_with(existing))
            {
                deduped.retain(|existing: &PathBuf| !existing.starts_with(&normalized));
                deduped.push(normalized);
            }
        }
        deduped.sort();
        deduped
    }

    pub fn excluded_paths(&self, home: &Path) -> Vec<PathBuf> {
        self.safety
            .excluded_paths
            .iter()
            .map(|value| {
                if let Some(stripped) = value.strip_prefix("~/") {
                    normalize_lexically(&home.join(stripped))
                } else if Path::new(value).is_absolute() {
                    normalize_lexically(Path::new(value))
                } else {
                    normalize_lexically(&home.join(value))
                }
            })
            .collect()
    }

    #[must_use]
    pub fn custom_rules(&self, home: &Path) -> Vec<CustomRuleResolved> {
        self.safety
            .custom_review_paths
            .iter()
            .map(|rule| {
                let path = if let Some(stripped) = rule.path.strip_prefix("~/") {
                    home.join(stripped)
                } else if Path::new(&rule.path).is_absolute() {
                    PathBuf::from(&rule.path)
                } else {
                    home.join(&rule.path)
                };
                let path = normalize_lexically(&path);
                CustomRuleResolved {
                    path,
                    reason: rule.reason.clone(),
                    minimum_age_days: rule.minimum_age_days.max(1),
                }
            })
            .collect()
    }
}

#[derive(Debug, Clone)]
pub struct CustomRuleResolved {
    pub path: PathBuf,
    pub reason: String,
    pub minimum_age_days: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invariants_cannot_be_weakened() {
        let mut config = Config::default();
        config.general.telemetry = true;
        config.scanner.follow_symlinks = true;
        config.safety.allow_unknown_paths = true;
        config.safety.protect_cloud_storage = false;
        config.quarantine.automatic_permanent_deletion = true;
        config.cleanup.require_confirmation = false;
        config.cleanup.minimum_age_days = 0;
        let warnings = config.enforce_safety_invariants();
        assert!(!config.general.telemetry);
        assert!(!config.scanner.follow_symlinks);
        assert!(!config.safety.allow_unknown_paths);
        assert!(config.safety.protect_cloud_storage);
        assert!(!config.quarantine.automatic_permanent_deletion);
        assert!(config.cleanup.require_confirmation);
        assert_eq!(config.cleanup.minimum_age_days, 1);
        assert!(warnings.len() >= 7);
    }

    #[test]
    fn profiles_bound_threads() {
        for profile in [Profile::Eco, Profile::Balanced, Profile::Performance] {
            let threads = profile.threads(Some(100));
            assert!((1..=32).contains(&threads));
        }
    }

    #[test]
    fn unknown_configuration_keys_fail_closed() {
        let result: std::result::Result<Config, toml::de::Error> =
            toml::from_str("[general]\nnot_a_real_key = true\n");
        assert!(result.is_err());
    }

    #[test]
    fn default_config_serializes() {
        let text = toml::to_string_pretty(&Config::default()).unwrap();
        assert!(text.contains("[general]"));
        let parsed: Config = toml::from_str(&text).unwrap();
        assert_eq!(parsed.cleanup.minimum_age_days, 7);
    }
}
