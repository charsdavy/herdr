//! Client-owned dialog. Workers return immutable views tagged with their
//! cancellation token. Closing or replacing a dialog fences late completions.
use super::*;
use crate::client::{
    endpoint::{self, EndpointCatalog, ProfileId},
    events::ClientLoopEvent,
};
use crate::tailscale::{self, Device};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::sync::mpsc::Sender;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Action {
    Load(bool),
    Login(bool),
    Browser(String),
    CopyLink(String),
    Saved,
    Edit(ProfileId, ProfileEdit),
    Pair(Device),
    Review(String, String, Box<Action>),
    Manage(&'static str, String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ProfileEdit {
    Enable(bool),
    Remove,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct View {
    pub message: String,
    pub rows: Vec<(String, Action)>,
    saved: Option<ProfileId>,
}
impl View {
    fn message(text: impl Into<String>) -> Self {
        Self {
            message: text.into(),
            ..Default::default()
        }
    }
    fn add(&mut self, label: impl Into<String>, action: Action) {
        self.rows.push((label.into(), action));
    }
}
pub(in crate::client) struct Update {
    stop: Arc<AtomicBool>,
    view: View,
}

#[derive(Debug)]
pub(super) struct Panel {
    pub view: View,
    pub selected: usize,
    action: Option<Action>,
    stop: Arc<AtomicBool>,
}
impl Drop for Panel {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}
impl Panel {
    fn new(action: Action) -> Self {
        let message = match action {
            Action::Pair(_) => "Requesting access…",
            _ => "Checking Tailscale…",
        };
        Self {
            view: View::message(message),
            selected: 0,
            action: Some(action),
            stop: Arc::new(AtomicBool::new(false)),
        }
    }
    pub fn select(&mut self, delta: isize) {
        self.selected = self
            .selected
            .saturating_add_signed(delta)
            .min(self.view.rows.len().saturating_sub(1));
    }
}

impl ClientShellState {
    pub(super) fn open_tailnet(&mut self, host: bool) {
        self.overlay = Some(ClientShellOverlay::Tailnet(Box::new(Panel::new(
            Action::Load(host),
        ))));
    }
    pub(super) fn choose_tailnet(&mut self, index: usize, outcome: &mut ClientShellInput) {
        let Some(ClientShellOverlay::Tailnet(panel)) = &mut self.overlay else {
            return;
        };
        let Some((_, action)) = panel.view.rows.get(index).cloned() else {
            return;
        };
        match action {
            Action::Browser(url) => outcome.actions.push(ClientShellAction::OpenSafeWebUrl(url)),
            Action::CopyLink(url) => outcome
                .actions
                .push(ClientShellAction::ClipboardWrite(url.into_bytes())),
            Action::Review(detail, label, confirmed) => {
                let mut view = View::message(detail);
                let cancel = if let Action::Manage("approve", id) = confirmed.as_ref() {
                    Action::Manage("deny", id.clone())
                } else if matches!(confirmed.as_ref(), Action::Edit(..)) {
                    Action::Saved
                } else {
                    Action::Load(true)
                };
                view.add(
                    if matches!(cancel, Action::Manage("deny", _)) {
                        "Deny"
                    } else {
                        "Cancel"
                    },
                    cancel,
                );
                view.add(label, *confirmed);
                panel.stop.store(true, Ordering::Release);
                panel.view = view;
                panel.selected = 0;
            }
            next => **panel = Panel::new(next),
        }
    }

    pub(in crate::client) fn start_tailnet_work(&mut self, tx: &Sender<ClientLoopEvent>) {
        let Some(ClientShellOverlay::Tailnet(panel)) = &mut self.overlay else {
            return;
        };
        let Some(action) = panel.action.take() else {
            return;
        };
        let stop = Arc::clone(&panel.stop);
        let tx = tx.clone();
        if let Err(err) = crate::thread_spawn::spawn_named("tailnet-actions", move || {
            let emit = |view| {
                if !stop.load(Ordering::Acquire) {
                    let _ = tx.blocking_send(ClientLoopEvent::Tailnet(Box::new(Update {
                        stop: stop.clone(),
                        view,
                    })));
                }
            };
            if let Err(error) = work(action, &stop, emit) {
                let mut view = View::message(error.to_string());
                view.add("Find machines", Action::Load(false));
                view.add("Manage saved machines", Action::Saved);
                view.add("Manage remote access", Action::Load(true));
                emit(view);
            }
        }) {
            panel.view = View::message(err.to_string());
        }
    }

    pub(in crate::client) fn tailnet_update(&mut self, update: Update) -> bool {
        let Some(ClientShellOverlay::Tailnet(panel)) = &mut self.overlay else {
            return false;
        };
        if !Arc::ptr_eq(&panel.stop, &update.stop)
            || panel.stop.load(Ordering::Acquire)
            || panel.view == update.view
        {
            return false;
        }
        // Never leave a destructive action selected when pending requests change.
        if panel.view.rows != update.view.rows {
            panel.selected = 0
        }
        let retry = update.view.saved.clone().map(ClientEndpointId::Tailscale);
        panel.view = update.view;
        if let Some(id) = retry {
            self.retry_machine(&id);
        }
        true
    }
    pub(in crate::client) fn take_tailnet_activation(&mut self) -> Option<ClientEndpointId> {
        let Some(ClientShellOverlay::Tailnet(panel)) = &self.overlay else {
            return None;
        };
        let id = ClientEndpointId::Tailscale(panel.view.saved.clone()?);
        if !self.endpoint_is_online(&id) {
            return None;
        }
        self.overlay = None;
        Some(id)
    }
}

fn work(action: Action, stop: &AtomicBool, emit: impl Fn(View)) -> std::io::Result<()> {
    use tailscale::call;
    let (host, login) = match action {
        Action::Pair(peer) => {
            let id = tailscale::pair(&peer, None, stop, |msg| emit(View::message(msg)))?;
            let mut view = View::message("Saved. Waiting for the first remote screen…");
            view.saved = Some(id);
            emit(view);
            return Ok(());
        }
        Action::Saved => {
            emit(saved_view()?);
            return Ok(());
        }
        Action::Edit(id, edit) => {
            {
                let _lock = endpoint::lock_catalog()?;
                let mut catalog = EndpointCatalog::load().map_err(std::io::Error::other)?;
                if !catalog
                    .profiles
                    .iter()
                    .any(|p| p.id == id && p.is_tailscale())
                {
                    return Err(std::io::Error::other("Machine is no longer available"));
                }
                match edit {
                    ProfileEdit::Enable(enabled) => catalog.set_enabled(&id, enabled),
                    ProfileEdit::Remove => catalog.remove_machine(&id),
                };
                catalog.store_tailnet().map_err(std::io::Error::other)?;
            }
            emit(saved_view()?);
            return Ok(());
        }
        Action::Manage(op, id) => {
            call(op, &id, stop)?;
            if op == "logout" {
                emit(View::message("Signed out. Remote access is off."));
                return Ok(());
            }
            (true, false)
        }
        Action::Load(host) => (host, false),
        Action::Login(host) => (host, true),
        Action::Review(..) | Action::Browser(_) | Action::CopyLink(_) => return Ok(()),
    };
    let mut logged_in = false;
    while !stop.load(Ordering::Acquire) {
        if !logged_in {
            let r = call(if login { "login" } else { "status" }, "", stop)?;
            match r.state.as_str() {
                "Running" => logged_in = true,
                "NeedsMachineAuth" => emit(View::message(
                    "Waiting for your tailnet administrator to approve this device.",
                )),
                _ if !login => {
                    let mut view=View::message(
                        "Join your tailnet as a separate Herdr device. Signing in does not enable inbound access."
                    );
                    view.add("Sign in to Tailscale", Action::Login(host));
                    view.add("Manage saved machines", Action::Saved);
                    emit(view);
                    return Ok(());
                }
                _ if !r.login.is_empty() => {
                    let mut view = View::message(format!(
                        "Open the sign-in link here or on another device.\n{}",
                        r.login
                    ));
                    view.add("Open in browser", Action::Browser(r.login.clone()));
                    view.add("Copy sign-in link", Action::CopyLink(r.login));
                    emit(view);
                }
                _ => emit(View::message("Waiting for the Tailscale sign-in link…")),
            }
        }
        if logged_in {
            if host {
                let result = call("requests", "", stop)?;
                let idle = result.session.is_empty();
                emit(host_view(result)?);
                if idle {
                    return Ok(());
                }
            } else {
                let devices = call("discover", "", stop)?.devices;
                let mut view = View::message(if devices.is_empty() {
                    "No available hosts. Enable remote access in Herdr on the other device and check the tailnet policy."
                } else {
                    "Select a host to request access. Confirm the matching code on that host the first time."
                });
                for peer in devices {
                    view.add(peer.label(), Action::Pair(peer))
                }
                view.add("Manage saved machines", Action::Saved);
                view.add("Manage access to this computer", Action::Load(true));
                emit(view);
            }
        }
        for _ in 0..if logged_in && !host { 50 } else { 10 } {
            if stop.load(Ordering::Acquire) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    Ok(())
}

fn saved_view() -> std::io::Result<View> {
    let mut view=View::message("Saved Tailscale machines. Removing a machine here leaves host approval and running processes intact.");
    let profiles = EndpointCatalog::load_profiles().map_err(std::io::Error::other)?;
    for p in profiles.iter().filter(|p| p.is_tailscale()) {
        let verb = if p.enabled { "Disable" } else { "Enable" };
        view.add(
            format!("{verb} {} / {}", p.label, p.session),
            Action::Edit(p.id.clone(), ProfileEdit::Enable(!p.enabled)),
        );
        view.add(
            format!("Remove {}", p.label),
            Action::Review(
                format!(
                    "Forget {} / {} on this computer? Revoke access separately on the host.",
                    p.label, p.session
                ),
                "Remove machine".into(),
                Box::new(Action::Edit(p.id.clone(), ProfileEdit::Remove)),
            ),
        );
    }
    if view.rows.is_empty() {
        view.message = "No saved Tailscale machines.".into();
    }
    view.add("Find machines", Action::Load(false));
    Ok(view)
}

fn host_view(r: tailscale::Reply) -> std::io::Result<View> {
    let mut view = View::default();
    if r.session.is_empty() {
        view.message = "Remote access is off. Select a running local session to share.".into();
        for s in crate::session::list_sessions()?
            .into_iter()
            .filter(|s| s.running)
        {
            let detail = format!(
                "Allow access requests for {}? Approved devices can run commands as your OS user. Only approve devices you control.",
                s.name
            );
            let allow = Action::Manage("share", s.name.clone());
            view.add(
                format!("Share {}", s.name),
                Action::Review(detail, "Enable remote access".into(), Box::new(allow)),
            );
        }
        if view.rows.is_empty() {
            view.message = "Start a local Herdr session before sharing.".into();
        }
        view.add("Refresh sessions", Action::Load(true));
    } else {
        view.message = format!(
            "Sharing {} · {} approved · {} pending\nKeep this panel open to review requests.",
            r.session,
            r.devices.len(),
            r.requests.len()
        );
        for p in r.requests {
            let detail = format!(
                "Check code {} on {}. Allow control of {}? This device can run commands as your OS user.",
                p.code,p.device.label(),r.session
            );
            let approve = Action::Manage("approve", p.id);
            view.add(
                format!("Review {} · {}", p.code, p.device.label()),
                Action::Review(detail, "Allow and remember".into(), Box::new(approve)),
            );
        }
        for d in r.devices {
            view.add(
                format!("Revoke {}", d.label()),
                Action::Review(
                    format!("Disconnect {} and forget its approval?", d.label()),
                    "Revoke access".into(),
                    Box::new(Action::Manage("revoke", d.id)),
                ),
            );
        }
        let stop = Action::Manage("unshare", String::new());
        view.add("Stop sharing", Action::Review(
            "Disconnect all devices and revoke their access? Session processes will keep running.".into(),
            "Stop sharing".into(),
            Box::new(stop)
        ));
    }
    view.add("Find machines", Action::Load(false));
    view.add(
        "Sign out of Tailscale",
        Action::Review(
            "Stop sharing and disconnect every Tailscale machine?".into(),
            "Sign out".into(),
            Box::new(Action::Manage("logout", String::new())),
        ),
    );
    Ok(view)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn review_defaults_to_deny_and_cannot_consume_a_stale_approval() {
        let mut shell = ClientShellState::new(ClientShellConfig::from_config(&Config::default()));
        shell.open_tailnet(true);
        let Some(ClientShellOverlay::Tailnet(panel)) = &mut shell.overlay else {
            panic!()
        };
        let stop = panel.stop.clone();
        panel.view.rows.push((
            "Review".into(),
            Action::Review(
                "match".into(),
                "Allow".into(),
                Box::new(Action::Manage("approve", "req".into())),
            ),
        ));
        shell.choose_tailnet(0, &mut ClientShellInput::default());
        assert!(stop.load(Ordering::Acquire));
        assert!(!shell.tailnet_update(Update {
            stop,
            view: View::message("stale")
        }));
        let Some(ClientShellOverlay::Tailnet(panel)) = &shell.overlay else {
            panic!()
        };
        assert_eq!(
            panel.view.rows[panel.selected].1,
            Action::Manage("deny", "req".into())
        );
    }
}
