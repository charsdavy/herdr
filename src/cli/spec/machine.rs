use clap::{Arg, Command};

use super::{json_flag, option};

pub(super) fn command() -> Command {
    Command::new("machine")
        .about("Manage saved machines")
        .subcommand(
            Command::new("list")
                .about("List saved machines")
                .arg(json_flag()),
        )
        .subcommand(
            Command::new("status")
                .about("Check saved machines without prompting for authentication")
                .arg(Arg::new("machine").value_name("LABEL_OR_ID"))
                .arg(json_flag()),
        )
        .subcommand(
            Command::new("reconnect")
                .about("Authenticate a saved machine in this terminal and verify connectivity")
                .arg(Arg::new("machine").value_name("LABEL_OR_ID").required(true)),
        )
        .subcommand(
            Command::new("add")
                .about("Save an SSH or Tailscale machine")
                .arg(super::flag("tailscale").help("Discover a Herdr host on your tailnet"))
                .arg(option("device","NODE_ID").requires("tailscale"))
                .arg(
                    Arg::new("ssh-target")
                        .value_name("SSH_TARGET")
                        .required_unless_present("tailscale").conflicts_with("tailscale"),
                )
                .arg(
                    option("label", "LABEL").help(
                        "Set the machine label shown in the sidebar (defaults to the SSH host, or host/session)",
                    ),
                )
                .arg(
                    option("remote-session", "NAME")
                        .help("Select a session explicitly (default without an interactive terminal)"),
                ),
        )
        .subcommand(
            profile_command("rename", "Rename a saved machine").arg(
                option("label", "LABEL")
                    .required(true)
                    .help("Set the machine label shown in the sidebar"),
            ),
        )
        .subcommand(profile_command("remove", "Remove a saved machine"))
        .subcommand(profile_command("enable", "Enable a saved machine"))
        .subcommand(profile_command("disable", "Disable a saved machine"))
}

fn profile_command(name: &'static str, about: &'static str) -> Command {
    Command::new(name).about(about).arg(
        Arg::new("profile-id")
            .value_name("PROFILE_ID")
            .required(true),
    )
}
