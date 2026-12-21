use crate::tailscale::{call, pair, Request};
use std::io::{self, IsTerminal, Write};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

static RUNNING: AtomicBool = AtomicBool::new(false);
fn interactive() -> io::Result<()> {
    if io::stdin().is_terminal() && io::stderr().is_terminal() {
        Ok(())
    } else {
        Err(io::Error::other(
            "Tailscale setup and access changes require an interactive terminal",
        ))
    }
}
fn answer(message: &str) -> io::Result<String> {
    interactive()?;
    eprint!("{message} ");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().into())
}
fn confirm(message: &str) -> io::Result<()> {
    if answer(&format!("{message} [y/N]"))?.eq_ignore_ascii_case("y") {
        Ok(())
    } else {
        Err(io::Error::other("cancelled"))
    }
}
fn login() -> io::Result<()> {
    interactive()?;
    let deadline = Instant::now() + Duration::from_secs(300);
    let mut last = String::new();
    while Instant::now() < deadline {
        let r = call("login", "", &RUNNING)?;
        if r.state == "Running" {
            if let Some(me) = r.local {
                eprintln!("Tailscale ready: {}", me.label());
            }
            return Ok(());
        }
        let prompt = if !r.login.is_empty() {
            format!(
                "Open this URL to add a separate Herdr device to your tailnet:\n{}",
                r.login
            )
        } else if r.state == "NeedsMachineAuth" {
            "Waiting for your tailnet administrator to approve this device.".into()
        } else {
            format!("Waiting for Tailscale ({})…", r.state)
        };
        if prompt != last {
            eprintln!("{prompt}");
            last = prompt;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Err(io::Error::other("Tailscale login timed out"))
}

fn approve(p: &Request, session: &str) -> io::Result<()> {
    eprintln!(
        "{} requests control of session {session}. Check code {} on both devices.",
        p.device.label(),
        p.code
    );
    let op = if answer("Allow and remember this device? It can run commands as your user. [y/N]")?
        .eq_ignore_ascii_case("y")
    {
        "approve"
    } else {
        "deny"
    };
    call(op, &p.id, &RUNNING)?;
    eprintln!("Request {op} completed.");
    Ok(())
}
pub(super) fn run(args: &[String]) -> io::Result<i32> {
    let args = args.iter().map(String::as_str).collect::<Vec<_>>();
    match args.as_slice() {
        ["status"] => {
            let r = call("status", "", &RUNNING)?;
            println!(
                "{} {}",
                r.state,
                r.local.map_or_else(String::new, |d| d.label())
            );
        }
        ["login"] => login()?,
        ["share"] => {
            interactive()?;
            let name = crate::session::active_name().unwrap_or_else(|| "default".into());
            if !crate::session::list_sessions()?
                .iter()
                .any(|s| s.name == name && s.running)
            {
                return Err(io::Error::other(format!(
                    "start Herdr session {name} on this host first"
                )));
            }
            login()?;
            confirm(&format!(
                "Share {name}? Approved devices can run commands as your OS user."
            ))?;
            call("share", &name, &RUNNING)?;
            eprintln!("Sharing {name}. Waiting for a request. Ctrl+C stops waiting but keeps sharing. Stop with `herdr tailscale unshare`.");
            loop {
                let r = call("requests", "", &RUNNING)?;
                if r.session != name || !r.devices.is_empty() {
                    break;
                }
                if let Some(p) = r.requests.first() {
                    approve(p, &name)?;
                    break;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        }
        ["requests"] => {
            let r = call("requests", "", &RUNNING)?;
            if r.session.is_empty() {
                println!("Remote access is off.");
                return Ok(0);
            }
            println!("Sharing {}", r.session);
            for p in r.requests {
                println!(
                    "pending {}  {}  code {}  expires {}",
                    p.id,
                    p.device.label(),
                    p.code,
                    p.expires
                );
            }
            for d in r.devices {
                println!("approved {}", d.label());
            }
        }
        ["approve", id] => {
            interactive()?;
            let r = call("requests", "", &RUNNING)?;
            let p = r
                .requests
                .iter()
                .find(|p| p.id == *id)
                .ok_or_else(|| io::Error::other("no such pairing request"))?;
            approve(p, &r.session)?;
        }
        [op @ ("deny" | "revoke"), id] => {
            interactive()?;
            call(op, id, &RUNNING)?;
            eprintln!("Access request or grant removed.");
        }
        [op @ ("unshare" | "logout")] => {
            interactive()?;
            if *op == "logout" {
                confirm("Stop sharing, disconnect all Tailscale machines and sign out?")?;
            }
            call(op, "", &RUNNING)?;
            eprintln!("Tailscale {op} completed.");
        }
        _ => {
            eprintln!("usage: herdr tailscale <login|status|share [--session NAME]|requests|approve REQUEST|deny REQUEST|revoke DEVICE|unshare|logout>");
            return Ok(2);
        }
    }
    Ok(0)
}

pub(super) fn add(args: &[String]) -> io::Result<i32> {
    let args = super::expand_equals_args(args, &["--label", "--device"]);
    let (mut label, mut peer, mut flag) = (None, None, false);
    let mut iter = args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        match arg {
            "--tailscale" if !flag => flag = true,
            "--label" if label.is_none() => {
                label = Some(
                    iter.next()
                        .ok_or_else(|| io::Error::other("missing --label"))?,
                )
            }
            "--device" if peer.is_none() => {
                peer = Some(
                    iter.next()
                        .ok_or_else(|| io::Error::other("missing --device"))?,
                )
            }
            _ => {
                return Err(io::Error::other(
                    "usage: herdr machine add --tailscale [--device NODE_ID] [--label NAME]",
                ))
            }
        }
    }
    connect(peer, label)
}
pub(super) fn connect(peer: Option<&str>, label: Option<&str>) -> io::Result<i32> {
    login()?;
    let devices = call("discover", peer.unwrap_or_default(), &RUNNING)?.devices;
    if devices.is_empty() {
        return Err(io::Error::other("no available Herdr hosts; enable remote access on the host and check the tailnet policy"));
    }
    for (i, d) in devices.iter().enumerate() {
        eprintln!("{}. {}", i + 1, d.label())
    }
    let index = if peer.is_some() {
        0
    } else {
        answer("Select a device number to connect:")?
            .parse::<usize>()
            .ok()
            .and_then(|v| v.checked_sub(1))
            .ok_or_else(|| io::Error::other("cancelled"))?
    };
    let device = devices
        .get(index)
        .ok_or_else(|| io::Error::other("unknown device"))?;
    let id = pair(device, label, &RUNNING, |s| eprintln!("{s}"))?;
    println!("Saved Tailscale machine {id}. Open Herdr clients connect automatically.");
    Ok(0)
}
