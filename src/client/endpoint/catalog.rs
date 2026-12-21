use std::collections::HashSet;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use super::ProfileId;

const CATALOG_VERSION: u32 = 1;
const SELECTION_VERSION: u32 = 1;
const MAX_CATALOG_BYTES: u64 = 64 * 1024;
const MAX_PROFILES: usize = 64;
pub(crate) const MAX_LABEL_BYTES: usize = 128;
const MAX_TARGET_BYTES: usize = 1024;
static NEXT_TEMP_FILE: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SavedMachine {
    pub(crate) id: ProfileId,
    pub(crate) label: String,
    pub(crate) target: Destination,
    pub(crate) session: String,
    pub(crate) enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum Destination {
    Ssh(String),
    Tailscale(crate::tailscale::Binding),
}

impl From<&str> for Destination {
    fn from(value: &str) -> Self {
        Self::Ssh(value.to_owned())
    }
}

impl SavedMachine {
    pub(crate) fn endpoint_id(&self) -> super::ClientEndpointId {
        match self.target {
            Destination::Ssh(_) => super::ClientEndpointId::Ssh(self.id.clone()),
            Destination::Tailscale(_) => super::ClientEndpointId::Tailscale(self.id.clone()),
        }
    }
    pub(crate) fn ssh_target(&self) -> std::io::Result<&str> {
        match &self.target {
            Destination::Ssh(s) => Ok(s),
            Destination::Tailscale(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Tailscale machines support interactive Herdr only; --machine automation is unavailable",
            )),
        }
    }

    pub(crate) fn is_tailscale(&self) -> bool {
        matches!(self.target, Destination::Tailscale(_))
    }

    pub(crate) fn new(
        label: impl Into<String>,
        target: impl Into<String>,
        session: impl Into<String>,
    ) -> Result<Self, String> {
        let profile = Self {
            id: ProfileId::generate(),
            label: label.into(),
            target: Destination::Ssh(target.into()),
            session: session.into(),
            enabled: true,
        };
        profile.validate()?;
        Ok(profile)
    }

    fn validate(&self) -> Result<(), String> {
        ProfileId::parse(self.id.to_string())?;
        let label = self.label.trim();
        if label.is_empty() {
            return Err("machine label cannot be empty".into());
        }
        if label.len() > MAX_LABEL_BYTES || label.chars().any(char::is_control) {
            return Err(format!(
                "machine label must be at most {MAX_LABEL_BYTES} bytes and contain no control characters"
            ));
        }
        let target = match &self.target {
            Destination::Tailscale(binding) => {
                if !binding.valid() {
                    return Err("invalid Tailscale machine identity".into());
                }
                return crate::session::validate_name(&self.session);
            }
            Destination::Ssh(target) => target,
        };
        if target.len() > MAX_TARGET_BYTES || target.chars().any(char::is_control) {
            return Err(format!(
                "SSH target must be at most {MAX_TARGET_BYTES} bytes and contain no control characters"
            ));
        }
        crate::remote::validate_remote_target(target).map(|_| ())?;
        let authority = target.strip_prefix("ssh://").unwrap_or(target);
        if authority
            .rsplit_once('@')
            .is_some_and(|(userinfo, _)| userinfo.contains(':'))
        {
            return Err("SSH target must not contain a password".into());
        }
        crate::session::validate_name(&self.session)?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EndpointCatalog {
    version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) selected_profile: Option<ProfileId>,
    #[serde(default, rename = "ssh")]
    pub(crate) profiles: Vec<SavedMachine>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EndpointSelection {
    version: u32,
    selected_profile: Option<ProfileId>,
}

impl Default for EndpointCatalog {
    fn default() -> Self {
        Self {
            version: CATALOG_VERSION,
            selected_profile: None,
            profiles: Vec::new(),
        }
    }
}

impl EndpointCatalog {
    pub(crate) fn load() -> Result<Self, String> {
        let mut catalog = Self::load_from_paths(&catalog_path(), &selection_path())?;
        catalog.append_tailnet(load_tailnet()?)?;
        Ok(catalog)
    }

    // A corrupt optional catalog must not disable other transports on startup.
    // Management commands always use the strict loader to avoid ambiguous writes.
    pub(crate) fn load_for_client() -> Self {
        let mut catalog =
            Self::load_from_paths(&catalog_path(), &selection_path()).unwrap_or_else(|error| {
                tracing::warn!(%error,"SSH catalog unavailable");
                Self::default()
            });
        if let Err(error) = load_tailnet().and_then(|profiles| catalog.append_tailnet(profiles)) {
            tracing::warn!(%error,"Tailscale catalog unavailable");
        }
        catalog
    }

    pub(crate) fn load_profiles() -> Result<Vec<SavedMachine>, String> {
        // Live clients keep their own selection, independent of other attached clients.
        let mut catalog = Self::load_from_path(&catalog_path())?;
        catalog.append_tailnet(load_tailnet()?)?;
        Ok(catalog.profiles)
    }

    fn load_from_paths(catalog_path: &Path, selection_path: &Path) -> Result<Self, String> {
        let mut catalog = Self::load_from_path(catalog_path)?;
        match load_selection_from_path(selection_path) {
            Ok(Some(selection)) => {
                let valid = selection.selected_profile.as_ref().is_none_or(|selected| {
                    catalog
                        .profiles
                        .iter()
                        .any(|profile| &profile.id == selected && profile.enabled)
                });
                if valid {
                    catalog.selected_profile = selection.selected_profile;
                } else {
                    tracing::warn!(
                        path = %selection_path.display(),
                        "saved endpoint selection is absent or disabled; using Local"
                    );
                }
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(
                    %error,
                    path = %selection_path.display(),
                    "saved endpoint selection is unavailable; using Local"
                );
            }
        }
        Ok(catalog)
    }

    pub(crate) fn store_profiles(&self) -> Result<(), String> {
        self.ssh_only().store_to_path(&catalog_path())
    }

    fn ssh_only(&self) -> Self {
        let mut ssh = self.clone();
        ssh.profiles.retain(|p| !p.is_tailscale());
        if !ssh
            .profiles
            .iter()
            .any(|p| Some(&p.id) == ssh.selected_profile.as_ref())
        {
            ssh.selected_profile = None;
        }
        ssh
    }

    pub(crate) fn store_selection(&self) -> Result<(), String> {
        self.store_selection_to_path(&selection_path())
    }

    fn store_selection_to_path(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        let content = serde_json::to_vec_pretty(&EndpointSelection {
            version: SELECTION_VERSION,
            selected_profile: self.selected_profile.clone().filter(|id| {
                self.profiles
                    .iter()
                    .any(|p| p.id == *id && !p.is_tailscale())
            }),
        })
        .map_err(|error| format!("failed to encode endpoint selection: {error}"))?;
        store_private_json(path, &content, "endpoint selection")
    }

    pub(crate) fn add_ssh(
        &mut self,
        label: impl Into<String>,
        target: impl Into<String>,
        session: impl Into<String>,
    ) -> Result<ProfileId, String> {
        if self.profiles.len() >= MAX_PROFILES {
            return Err(format!("at most {MAX_PROFILES} machines can be saved"));
        }
        let profile = SavedMachine::new(label, target, session)?;
        if self.profiles.iter().any(|p| {
            p.is_tailscale() && (p.label == profile.label || p.id.as_str() == profile.label)
        }) {
            return Err("a Tailscale machine already uses this label".into());
        }
        let id = profile.id.clone();
        self.profiles.push(profile);
        Ok(id)
    }

    pub(crate) fn rename_machine(
        &mut self,
        id: &ProfileId,
        label: impl Into<String>,
    ) -> Result<bool, String> {
        let Some(index) = self.profiles.iter().position(|profile| &profile.id == id) else {
            return Ok(false);
        };
        let mut renamed = self.profiles[index].clone();
        renamed.label = label.into();
        renamed.validate()?;
        self.profiles[index] = renamed;
        Ok(true)
    }

    pub(crate) fn remove_machine(&mut self, id: &ProfileId) -> bool {
        let previous_len = self.profiles.len();
        self.profiles.retain(|profile| &profile.id != id);
        if self.selected_profile.as_ref() == Some(id) {
            self.selected_profile = None;
        }
        self.profiles.len() != previous_len
    }

    pub(crate) fn select_local(&mut self) {
        self.selected_profile = None;
    }

    pub(crate) fn select_endpoint(&mut self, endpoint_id: &super::ClientEndpointId) -> bool {
        match endpoint_id {
            super::ClientEndpointId::Local => {
                self.select_local();
                true
            }
            super::ClientEndpointId::Ssh(profile_id)
            | super::ClientEndpointId::Tailscale(profile_id) => {
                self.profiles
                    .iter()
                    .any(|p| p.endpoint_id() == *endpoint_id)
                    && self.select_machine(profile_id)
            }
        }
    }

    pub(crate) fn select_machine(&mut self, id: &ProfileId) -> bool {
        if !self
            .profiles
            .iter()
            .any(|profile| &profile.id == id && profile.enabled)
        {
            return false;
        }
        self.selected_profile = Some(id.clone());
        true
    }

    pub(crate) fn has_enabled_machine(&self) -> bool {
        self.profiles.iter().any(|profile| profile.enabled)
    }

    pub(crate) fn contains_enabled_target_session(&self, target: &str, session: &str) -> bool {
        self.profiles.iter().any(|profile| {
            profile.enabled
                && matches!(&profile.target, Destination::Ssh(t) if t == target)
                && profile.session == session
        })
    }

    pub(crate) fn set_enabled(&mut self, id: &ProfileId, enabled: bool) -> bool {
        let Some(profile) = self.profiles.iter_mut().find(|profile| &profile.id == id) else {
            return false;
        };
        profile.enabled = enabled;
        if !enabled && self.selected_profile.as_ref() == Some(id) {
            self.selected_profile = None;
        }
        true
    }

    fn validate(&self) -> Result<(), String> {
        if self.version != CATALOG_VERSION {
            return Err(format!(
                "unsupported endpoint catalog version {}; expected {CATALOG_VERSION}",
                self.version
            ));
        }
        if self.profiles.len() > MAX_PROFILES {
            return Err(format!(
                "endpoint catalog contains more than {MAX_PROFILES} machines"
            ));
        }
        let mut ids = HashSet::new();
        for profile in &self.profiles {
            profile.validate()?;
            if !ids.insert(profile.id.clone()) {
                return Err(format!("duplicate endpoint profile id {}", profile.id));
            }
        }
        if self.selected_profile.as_ref().is_some_and(|selected| {
            !self
                .profiles
                .iter()
                .any(|profile| &profile.id == selected && profile.enabled)
        }) {
            return Err("selected SSH endpoint is absent or disabled in the catalog".into());
        }
        Ok(())
    }

    fn load_from_path(path: &Path) -> Result<Self, String> {
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => {
                return Err(format!(
                    "failed to open endpoint catalog {}: {error}",
                    path.display()
                ))
            }
        };
        let metadata = file
            .metadata()
            .map_err(|error| format!("failed to inspect endpoint catalog: {error}"))?;
        if metadata.len() > MAX_CATALOG_BYTES {
            return Err("endpoint catalog exceeds the storage limit".into());
        }
        let mut content = String::new();
        file.take(MAX_CATALOG_BYTES + 1)
            .read_to_string(&mut content)
            .map_err(|error| format!("failed to read endpoint catalog: {error}"))?;
        if content.len() as u64 > MAX_CATALOG_BYTES {
            return Err("endpoint catalog exceeds the storage limit".into());
        }
        let catalog: Self = serde_json::from_str(&content)
            .map_err(|error| format!("stored endpoint catalog is invalid: {error}"))?;
        if catalog.profiles.iter().any(SavedMachine::is_tailscale) {
            return Err("invalid SSH catalog destination".into());
        }
        catalog.validate()?;
        Ok(catalog)
    }

    fn store_to_path(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        let content = serde_json::to_vec_pretty(self)
            .map_err(|error| format!("failed to encode endpoint catalog: {error}"))?;
        store_private_json(path, &content, "endpoint catalog")
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TailnetCatalog {
    version: u32,
    machines: Vec<SavedMachine>,
}

fn tailnet_path() -> PathBuf {
    catalog_path().with_file_name("tailscale-endpoints.json")
}

fn load_tailnet() -> Result<Vec<SavedMachine>, String> {
    let mut buf = Vec::new();
    match std::fs::File::open(tailnet_path()) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.to_string()),
        Ok(file) => {
            file.take(MAX_CATALOG_BYTES + 1)
                .read_to_end(&mut buf)
                .map_err(|e| e.to_string())?;
        }
    }
    if buf.len() as u64 > MAX_CATALOG_BYTES {
        return Err("Tailscale catalog too large".into());
    }
    let catalog: TailnetCatalog = serde_json::from_slice(&buf).map_err(|e| e.to_string())?;
    if catalog.version != CATALOG_VERSION {
        return Err("unsupported Tailscale catalog version".into());
    }
    Ok(catalog.machines)
}

impl EndpointCatalog {
    fn append_tailnet(&mut self, machines: Vec<SavedMachine>) -> Result<(), String> {
        let n = self.profiles.len();
        for p in machines {
            if !p.is_tailscale()
                || self.profiles.iter().any(|q| {
                    q.id == p.id
                        || q.target == p.target
                        || q.id.as_str() == p.label
                        || p.id.as_str() == q.label
                })
            {
                self.profiles.truncate(n);
                return Err("invalid or duplicate Tailscale machine".into());
            }
            self.profiles.push(p);
        }
        if let Err(err) = self.validate() {
            self.profiles.truncate(n);
            return Err(err);
        }
        Ok(())
    }

    pub(crate) fn selected_endpoint(&self) -> super::ClientEndpointId {
        self.profiles
            .iter()
            .find(|p| Some(&p.id) == self.selected_profile.as_ref())
            .map_or(super::ClientEndpointId::Local, SavedMachine::endpoint_id)
    }
    pub(crate) fn store_tailnet(&self) -> Result<(), String> {
        self.validate()?;
        let machines = self
            .profiles
            .iter()
            .filter(|p| p.is_tailscale())
            .cloned()
            .collect();
        let content = serde_json::to_vec_pretty(&TailnetCatalog {
            version: CATALOG_VERSION,
            machines,
        })
        .map_err(|e| e.to_string())?;
        store_private_json(&tailnet_path(), &content, "Tailscale catalog")
    }
}

pub(crate) fn lock_catalog() -> io::Result<std::fs::File> {
    let path = catalog_path().with_file_name("machines.lock");
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .read(true)
        .open(path)?;
    lock.lock()?;
    Ok(lock)
}

pub(crate) fn save_tailscale(
    label: &str,
    session: &str,
    binding: crate::tailscale::Binding,
) -> io::Result<ProfileId> {
    let _lock = lock_catalog()?;
    let mut catalog = EndpointCatalog::load().map_err(io::Error::other)?;
    let existing = catalog.profiles.iter_mut().find(|p| {
        matches!(&p.target, Destination::Tailscale(b) if b.owner == binding.owner && b.peer == binding.peer)
            && p.session == session
    });
    let target = Destination::Tailscale(binding);
    let id = if let Some(old) = existing {
        old.target = target;
        old.enabled = true;
        old.id.clone()
    } else {
        if catalog
            .profiles
            .iter()
            .any(|p| p.label == label || p.id.as_str() == label)
        {
            return Err(io::Error::other(
                "machine label in use; choose another with herdr machine add --tailscale --label NAME",
            ));
        }
        let id = ProfileId::generate();
        catalog.profiles.push(SavedMachine {
            id: id.clone(),
            label: label.into(),
            target,
            session: session.into(),
            enabled: true,
        });
        id
    };
    catalog.store_tailnet().map_err(io::Error::other)?;
    Ok(id)
}

fn load_selection_from_path(path: &Path) -> Result<Option<EndpointSelection>, String> {
    let content = match std::fs::read(path) {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("failed to read endpoint selection: {error}")),
    };
    if content.len() as u64 > MAX_CATALOG_BYTES {
        return Err("endpoint selection exceeds the storage limit".into());
    }
    let selection: EndpointSelection = serde_json::from_slice(&content)
        .map_err(|error| format!("stored endpoint selection is invalid: {error}"))?;
    if selection.version != SELECTION_VERSION {
        return Err(format!(
            "unsupported endpoint selection version {}; expected {SELECTION_VERSION}",
            selection.version
        ));
    }
    Ok(Some(selection))
}

pub(super) fn store_private_json(
    path: &Path,
    content: &[u8],
    description: &str,
) -> Result<(), String> {
    if content.len() as u64 > MAX_CATALOG_BYTES {
        return Err(format!("{description} exceeds the storage limit"));
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("invalid {description} path: {}", path.display()))?;
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("failed to create {description} directory: {error}"))?;
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(format!(
                "refusing to replace {description} through a non-file path"
            ));
        }
    }

    let sequence = NEXT_TEMP_FILE.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(".endpoints-{}-{sequence}.tmp", std::process::id()));
    let mut temp = crate::platform::create_private_state_file(&temp_path)
        .map_err(|error| format!("failed to create {description}: {error}"))?;
    if let Err(error) = temp.write_all(content).and_then(|()| temp.sync_all()) {
        drop(temp);
        let _ = std::fs::remove_file(&temp_path);
        return Err(format!("failed to write {description}: {error}"));
    }
    drop(temp);
    if let Err(error) = crate::platform::replace_file(&temp_path, path) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(format!("failed to activate {description}: {error}"));
    }
    crate::platform::sync_parent_directory(parent)
        .map_err(|error| format!("failed to persist {description} directory: {error}"))
}

pub(crate) fn catalog_path() -> PathBuf {
    crate::config::state_dir()
        .join("client")
        .join("endpoints.json")
}

fn selection_path() -> PathBuf {
    crate::config::state_dir()
        .join("client")
        .join("endpoint-selection.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(name: &str) -> PathBuf {
        std::env::temp_dir()
            .join(format!(
                "herdr-endpoint-catalog-{}-{name}",
                std::process::id()
            ))
            .join("endpoints.json")
    }

    fn tailnet_machine() -> SavedMachine {
        SavedMachine {
            id: ProfileId::generate(),
            label: "office".into(),
            session: "agents".into(),
            enabled: true,
            target: Destination::Tailscale(crate::tailscale::Binding {
                owner: "network/42/client".into(),
                peer: "node1".into(),
                share: "a".repeat(32),
            }),
        }
    }

    #[test]
    fn tailscale_selection_never_enters_the_legacy_ssh_catalog() {
        let mut catalog = EndpointCatalog::default();
        catalog.add_ssh("dev", "example", "default").unwrap();
        let initial = serde_json::to_value(&catalog).unwrap();
        let tail = tailnet_machine();
        let selected = tail.endpoint_id();
        assert!(tail.ssh_target().is_err());
        catalog.append_tailnet(vec![tail.clone()]).unwrap();
        assert!(catalog.select_endpoint(&selected));
        assert_eq!(catalog.selected_endpoint(), selected);
        assert!(!catalog.select_endpoint(&super::super::ClientEndpointId::Ssh(tail.id.clone())));
        assert_eq!(serde_json::to_value(catalog.ssh_only()).unwrap(), initial);
        assert!(catalog.add_ssh("office", "elsewhere", "default").is_err());
        let path = path("tailscale-selection");
        catalog.store_selection_to_path(&path).unwrap();
        let persisted = std::fs::read_to_string(&path).unwrap();
        assert!(!persisted.contains(tail.id.as_str()));
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn invalid_tailnet_catalog_is_atomic_and_cannot_inject_an_ssh_target() {
        let mut catalog = EndpointCatalog::default();
        catalog.add_ssh("first", "host", "default").unwrap();
        let before = catalog.clone();
        let mut bad = tailnet_machine();
        bad.target = Destination::Ssh("example".into());
        assert!(catalog
            .append_tailnet(vec![tailnet_machine(), bad])
            .is_err());
        assert_eq!(catalog, before);
        let mut collision = tailnet_machine();
        collision.id = catalog.profiles[0].id.clone();
        assert!(catalog.append_tailnet(vec![collision]).is_err());
        assert_eq!(catalog, before);
    }

    #[test]
    fn catalog_roundtrip_persists_profiles_without_secret_fields() {
        let path = path("roundtrip");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
        let mut catalog = EndpointCatalog::default();
        let id = catalog
            .add_ssh("Build", "ssh://dev@build.example:2222", "agents")
            .unwrap();
        assert!(catalog.select_machine(&id));
        catalog.store_to_path(&path).unwrap();

        let encoded = std::fs::read_to_string(&path).unwrap();
        assert!(!encoded.contains("password"));
        assert!(!encoded.contains("private_key"));
        assert!(!encoded.contains("control_socket"));
        let loaded = EndpointCatalog::load_from_path(&path).unwrap();
        assert_eq!(loaded, catalog);
        assert_eq!(loaded.profiles[0].id, id);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn duplicate_target_and_session_profiles_keep_distinct_opaque_ids() {
        let mut catalog = EndpointCatalog::default();
        let first = catalog.add_ssh("One", "build", "default").unwrap();
        let second = catalog.add_ssh("Two", "build", "default").unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn catalog_rejects_passwords_embedded_in_ssh_targets() {
        let mut catalog = EndpointCatalog::default();
        assert!(catalog
            .add_ssh("Build", "ssh://dev:secret@build.example", "default")
            .unwrap_err()
            .contains("must not contain a password"));
        assert!(catalog
            .add_ssh("Build", "dev:secret@build.example", "default")
            .is_err());
        assert!(catalog
            .add_ssh("Build", "ssh://dev@[::1]:2222", "default")
            .is_ok());
    }

    #[test]
    fn interactive_bootstrap_matches_only_enabled_target_and_session() {
        let mut catalog = EndpointCatalog::default();
        let id = catalog.add_ssh("Build", "build", "agents").unwrap();
        assert!(catalog.contains_enabled_target_session("build", "agents"));
        assert!(!catalog.contains_enabled_target_session("build", "default"));
        assert!(catalog.set_enabled(&id, false));
        assert!(!catalog.contains_enabled_target_session("build", "agents"));
    }

    #[test]
    fn rename_changes_only_the_machine_label() {
        let mut catalog = EndpointCatalog::default();
        let id = catalog.add_ssh("Old", "build", "agents").unwrap();
        let original = catalog.profiles[0].clone();

        assert!(catalog.rename_machine(&id, "New").unwrap());
        assert_eq!(catalog.profiles[0].label, "New");
        assert_eq!(catalog.profiles[0].id, original.id);
        assert_eq!(catalog.profiles[0].target, original.target);
        assert_eq!(catalog.profiles[0].session, original.session);
        assert!(catalog.rename_machine(&id, "\n").is_err());
        assert_eq!(catalog.profiles[0].label, "New");
    }

    #[test]
    fn removal_and_disable_return_selection_to_local() {
        let mut catalog = EndpointCatalog::default();
        let first = catalog.add_ssh("One", "one", "default").unwrap();
        assert!(catalog.select_machine(&first));
        assert!(catalog.set_enabled(&first, false));
        assert_eq!(catalog.selected_profile, None);

        assert!(catalog.set_enabled(&first, true));
        assert!(catalog.select_machine(&first));
        assert!(catalog.remove_machine(&first));
        assert_eq!(catalog.selected_profile, None);
    }

    #[test]
    fn catalog_rejects_unknown_fields_instead_of_retaining_possible_secrets() {
        let path = path("unknown-field");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            r#"{
              "version": 1,
              "ssh": [{
                "id": "0123456789abcdef0123456789abcdef",
                "label": "Build",
                "target": "build",
                "session": "default",
                "enabled": true,
                "password": "must-not-be-accepted"
              }]
            }"#,
        )
        .unwrap();
        assert!(EndpointCatalog::load_from_path(&path)
            .unwrap_err()
            .contains("unknown field"));
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn storing_selection_does_not_rewrite_profile_membership() {
        let catalog_path = path("separate-selection");
        let selection_path = catalog_path.with_file_name("selection.json");
        let _ = std::fs::remove_dir_all(catalog_path.parent().unwrap());
        let mut catalog = EndpointCatalog::default();
        let id = catalog.add_ssh("Build", "build", "agents").unwrap();
        catalog.store_to_path(&catalog_path).unwrap();
        let profiles_before = std::fs::read(&catalog_path).unwrap();

        assert!(catalog.select_machine(&id));
        catalog.store_selection_to_path(&selection_path).unwrap();

        assert_eq!(std::fs::read(&catalog_path).unwrap(), profiles_before);
        assert_eq!(
            load_selection_from_path(&selection_path)
                .unwrap()
                .unwrap()
                .selected_profile,
            Some(id)
        );
        std::fs::remove_dir_all(catalog_path.parent().unwrap()).unwrap();
    }

    #[test]
    fn malformed_selection_does_not_discard_saved_profiles() {
        let catalog_path = path("malformed-selection");
        let selection_path = catalog_path.with_file_name("selection.json");
        let _ = std::fs::remove_dir_all(catalog_path.parent().unwrap());
        let mut catalog = EndpointCatalog::default();
        let id = catalog.add_ssh("Build", "build", "agents").unwrap();
        catalog.store_to_path(&catalog_path).unwrap();
        std::fs::write(&selection_path, b"not json").unwrap();

        let loaded = EndpointCatalog::load_from_paths(&catalog_path, &selection_path).unwrap();
        assert_eq!(loaded.profiles.len(), 1);
        assert_eq!(loaded.profiles[0].id, id);
        assert_eq!(loaded.selected_profile, None);
        std::fs::remove_dir_all(catalog_path.parent().unwrap()).unwrap();
    }

    #[test]
    fn absent_selected_profile_falls_back_without_discarding_catalog() {
        let catalog_path = path("absent-selection");
        let selection_path = catalog_path.with_file_name("selection.json");
        let _ = std::fs::remove_dir_all(catalog_path.parent().unwrap());
        let mut catalog = EndpointCatalog::default();
        let saved = catalog.add_ssh("Build", "build", "agents").unwrap();
        catalog.store_to_path(&catalog_path).unwrap();
        let missing = ProfileId::parse("fedcba9876543210fedcba9876543210").unwrap();
        store_private_json(
            &selection_path,
            &serde_json::to_vec(&EndpointSelection {
                version: SELECTION_VERSION,
                selected_profile: Some(missing),
            })
            .unwrap(),
            "endpoint selection",
        )
        .unwrap();

        let loaded = EndpointCatalog::load_from_paths(&catalog_path, &selection_path).unwrap();
        assert_eq!(loaded.profiles[0].id, saved);
        assert_eq!(loaded.selected_profile, None);
        std::fs::remove_dir_all(catalog_path.parent().unwrap()).unwrap();
    }

    #[test]
    fn invalid_or_missing_selected_profile_is_rejected() {
        let catalog = EndpointCatalog {
            selected_profile: Some(ProfileId::parse("0123456789abcdef0123456789abcdef").unwrap()),
            ..EndpointCatalog::default()
        };
        assert!(catalog.validate().is_err());
    }
}
