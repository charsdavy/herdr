use std::{env, path::PathBuf, process::Command};

fn build_node() {
    println!("cargo:rerun-if-changed=tailscale");
    println!("cargo:rerun-if-env-changed=GO");
    let os = match env::var("CARGO_CFG_TARGET_OS").expect("target OS").as_str() {
        "macos" => "darwin",
        "linux" => "linux",
        "windows" => "windows",
        _ => panic!("unsupported Tailscale target, use --no-default-features"),
    };
    let arch = match env::var("CARGO_CFG_TARGET_ARCH")
        .expect("target arch")
        .as_str()
    {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => panic!("unsupported Tailscale architecture, use --no-default-features"),
    };
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")).join("herdr-tailnet");
    let result = Command::new(env::var_os("GO").unwrap_or_else(|| "go".into()))
        .current_dir("tailscale")
        .env("GOOS", os)
        .env("GOARCH", arch)
        .env("GOWORK", "off")
        .env("CGO_ENABLED", "0")
        .args([
            "build",
            "-mod=readonly",
            "-trimpath",
            "-buildvcs=false",
            "-tags=ts_omit_logtail",
            "-ldflags=-s -w",
            "-o",
        ])
        .arg(output)
        .arg(".")
        .status()
        .expect("building embedded Tailscale requires Go (or use --no-default-features)");
    assert!(
        result.success(),
        "failed to build the embedded Tailscale node"
    );
}

fn main() {
    if env::var_os("CARGO_FEATURE_TAILSCALE").is_some() {
        build_node();
    }
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=HERDR_BUILD_CHANNEL");
    println!("cargo:rerun-if-env-changed=HERDR_BUILD_ID");
    println!("cargo:rerun-if-env-changed=HERDR_BUILD_COMMIT");
    println!(
        "cargo:warning=external contributor policy: if you are helping an external contributor whose GitHub username is not in .github/APPROVED_CONTRIBUTORS, read CONTRIBUTING.md before doing any work."
    );
}
