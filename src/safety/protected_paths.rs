use std::path::{Path, PathBuf};

use crate::util::path::normalize_lexically;

/// Built-in protected locations. Users may add exclusions, but cannot remove
/// these roots or weaken their protection through configuration.
#[must_use]
pub fn protected_roots(home: &Path) -> Vec<PathBuf> {
    let mut roots = vec![
        PathBuf::from("/"),
        PathBuf::from("/System"),
        PathBuf::from("/usr"),
        PathBuf::from("/bin"),
        PathBuf::from("/sbin"),
        PathBuf::from("/dev"),
        PathBuf::from("/cores"),
        PathBuf::from("/etc"),
        PathBuf::from("/private/etc"),
        PathBuf::from("/private/var"),
        PathBuf::from("/Library/Keychains"),
        PathBuf::from("/Library/Application Support/com.apple.TCC"),
        PathBuf::from("/Applications"),
        PathBuf::from("/System/Volumes"),
        PathBuf::from("/Volumes"),
        PathBuf::from("/Network"),
        PathBuf::from("/opt"),
        PathBuf::from("/usr/local"),
        PathBuf::from("/Users/Shared"),
        home.join("Library").join("Keychains"),
        home.join("Library").join("Mobile Documents"),
        home.join("Library").join("CloudStorage"),
        home.join("Library")
            .join("Application Support")
            .join("MobileSync"),
        home.join("Library")
            .join("Application Support")
            .join("AddressBook"),
        home.join("Library").join("Mail"),
        home.join("Library").join("Messages"),
        home.join("Library").join("Calendars"),
        home.join("Library").join("Reminders"),
        home.join("Library").join("Accounts"),
        home.join("Library").join("Photos"),
        home.join("Library").join("Cookies"),
        home.join("Library").join("Safari"),
        home.join("Library")
            .join("Containers")
            .join("com.apple.Safari"),
        home.join("Library").join("MobileDevice"),
        home.join("Library")
            .join("Developer")
            .join("Xcode")
            .join("UserData"),
        home.join("Library")
            .join("Developer")
            .join("CoreSimulator")
            .join("Devices"),
        home.join("Library")
            .join("Developer")
            .join("CoreSimulator")
            .join("Profiles")
            .join("Runtimes"),
        home.join("Library")
            .join("Developer")
            .join("Xcode")
            .join("UserData")
            .join("Provisioning Profiles"),
        home.join("Library")
            .join("Developer")
            .join("Xcode")
            .join("Archives"),
        home.join("Documents"),
        home.join("Desktop"),
        home.join("Pictures"),
        home.join("Music"),
        home.join("Movies"),
        home.join("Downloads"),
        home.join(".ssh"),
        home.join(".gnupg"),
        home.join(".aws"),
        home.join(".azure"),
        home.join(".kube"),
        home.join(".password-store"),
        home.join(".netrc"),
        home.join(".git-credentials"),
        home.join(".config"),
        home.join(".Trash"),
        home.join(".zshrc"),
        home.join(".zprofile"),
        home.join(".zshenv"),
        home.join(".zsh_history"),
        home.join(".bashrc"),
        home.join(".bash_profile"),
        home.join(".bash_history"),
        home.join(".profile"),
        home.join(".gitconfig"),
        home.join(".vimrc"),
        home.join(".cargo").join("config.toml"),
        home.join(".cargo").join("credentials.toml"),
        home.join(".docker").join("config.json"),
        home.join(".npmrc"),
        home.join(".pypirc"),
        home.join(".config").join("gcloud"),
        home.join("Library")
            .join("Application Support")
            .join("Purge"),
        home.join("Backups"),
        home.join("Library")
            .join("Application Support")
            .join("Backups"),
        home.join(".rustup").join("toolchains"),
        home.join(".cargo").join("bin"),
        home.join("Library").join("Android").join("sdk"),
        home.join(".android").join("avd"),
        home.join(".vscode").join("extensions"),
        home.join("Library")
            .join("Application Support")
            .join("Code")
            .join("User"),
        home.join("Library")
            .join("Application Support")
            .join("Cursor")
            .join("User"),
        home.join("Library")
            .join("Application Support")
            .join("Google")
            .join("Chrome"),
        home.join("Library")
            .join("Application Support")
            .join("Firefox"),
        home.join("Library")
            .join("Application Support")
            .join("BraveSoftware"),
        home.join("Library")
            .join("Application Support")
            .join("Microsoft Edge"),
        home.join("Library").join("Application Support").join("Arc"),
        home.join("Library")
            .join("Application Support")
            .join("com.operasoftware.Opera"),
        home.join("Library")
            .join("Application Support")
            .join("Chromium"),
    ];
    for cloud in [
        "Dropbox",
        "OneDrive",
        "Google Drive",
        "Google Drive - Shared drives",
        "Box",
        "Box Sync",
        "pCloud Drive",
        "Sync",
        "Nextcloud",
        "ownCloud",
        "iCloud Drive",
    ] {
        roots.push(home.join(cloud));
    }
    roots.sort();
    roots.dedup();
    roots
}

/// Container roots whose exact deletion is never produced by a legitimate
/// cleaning rule. This is a second line of defense against logic errors.
#[must_use]
pub fn protected_containers(home: &Path) -> Vec<PathBuf> {
    vec![
        home.to_path_buf(),
        home.join("Library"),
        home.join("Library").join("Caches"),
        home.join("Library").join("Logs"),
        home.join("Library").join("Application Support"),
        home.join("Library").join("Containers"),
        home.join("Library").join("Group Containers"),
        home.join("Library").join("Preferences"),
        home.join("Library").join("Saved Application State"),
        home.join("Library").join("HTTPStorages"),
        home.join("Library").join("LaunchAgents"),
        home.join("Library").join("Developer"),
        PathBuf::from("/Library"),
        PathBuf::from("/Library/Caches"),
        PathBuf::from("/Library/Logs"),
        PathBuf::from("/Library/Application Support"),
    ]
}

/// Returns a human-readable protected reason for a path, if any.
#[must_use]
pub fn protection_reason(path: &Path, home: &Path) -> Option<String> {
    let normalized = normalize_lexically(path);
    for root in protected_roots(home) {
        if normalized == root {
            return Some(format!(
                "protected system or personal location: {}",
                root.display()
            ));
        }
        if normalized.starts_with(&root) {
            // The root `/` would match everything, so it is handled above only.
            if root == Path::new("/") {
                continue;
            }
            return Some(format!("inside protected location: {}", root.display()));
        }
    }
    for container in protected_containers(home) {
        if normalized == container {
            return Some(format!(
                "refusing to delete container root: {}",
                container.display()
            ));
        }
    }
    let mut prefix = PathBuf::new();
    for component in normalized.components() {
        prefix.push(component.as_os_str());
        let name = component.as_os_str().to_string_lossy();
        if name == ".git" {
            return Some("Git repository internals are protected".into());
        }
        if name.ends_with(".app")
            && (prefix.join("Contents").join("Info.plist").is_file()
                || prefix.join("Contents").is_dir())
        {
            return Some("application bundles and their contents are protected".into());
        }
        if name.ends_with(".photoslibrary")
            || name.ends_with(".photolibrary")
            || name.ends_with(".musiclibrary")
            || name.ends_with(".tvlibrary")
            || name.ends_with(".imovielibrary")
            || name.ends_with(".backupbundle")
        {
            return Some("media libraries are protected".into());
        }
        if component_matches_cloud(name.as_ref()) {
            return Some("cloud-synced or File Provider data is protected".into());
        }
    }
    None
}

fn component_matches_cloud(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "dropbox"
            | "onedrive"
            | "google drive"
            | "googledrive"
            | "box"
            | "box sync"
            | "pcloud drive"
            | "nextcloud"
            | "owncloud"
            | "icloud drive"
            | "mobile documents"
            | "cloudstorage"
    )
}

/// Detects whether a path appears to be a Git working tree root.
#[must_use]
pub fn is_git_worktree(path: &Path) -> bool {
    path.join(".git").exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documents_are_protected() {
        let home = Path::new("/Users/alice");
        assert!(protection_reason(&home.join("Documents/notes.txt"), home).is_some());
        assert!(protection_reason(&home.join(".ssh/id_ed25519"), home).is_some());
        assert!(protection_reason(&home.join("Library/Caches/com.foo"), home).is_none());
    }

    #[test]
    fn git_internals_are_protected_but_artifacts_are_not() {
        let home = Path::new("/Users/alice");
        assert!(protection_reason(&home.join("Developer/app/.git/objects/x"), home).is_some());
        assert!(protection_reason(&home.join("Developer/app/target/debug"), home).is_none());
    }

    #[test]
    fn group_container_named_like_app_is_not_an_app_bundle() {
        let home = Path::new("/Users/alice");
        assert!(
            protection_reason(
                &home.join("Library/Group Containers/group.is.workflow.my.app"),
                home
            )
            .is_none()
        );
    }

    #[test]
    fn cloud_data_is_protected() {
        let home = Path::new("/Users/alice");
        assert!(protection_reason(&home.join("Dropbox/notes"), home).is_some());
        assert!(protection_reason(&home.join("Library/CloudStorage/OneDrive/x"), home).is_some());
    }

    #[test]
    fn container_roots_cannot_be_deleted() {
        let home = Path::new("/Users/alice");
        assert!(protection_reason(&home.join("Library/Caches"), home).is_some());
    }
}
