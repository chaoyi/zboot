//! `dataset`'s root half. Only `dataset` runs it, through `sudo -n`.

use anyhow::{Context, Result, ensure};
use clap::Parser;
use dataset::{
    config::{Config, REGISTRY},
    custody::DIR,
    key::KeyBytes,
    observe::Native,
    root::{self, Input, Request},
    storage::System,
};
use std::{io::IsTerminal, path::Path, process::ExitCode};

/// Keep only a fixed search path: the library runs `zfs` by name, and a key
/// on its stdin must reach only the system's own.
#[allow(unsafe_code)]
fn clean_environment() {
    let names: Vec<_> = std::env::vars_os().map(|(name, _)| name).collect();
    for name in names {
        // SAFETY: the first thing main does; no other thread exists yet.
        unsafe { std::env::remove_var(name) };
    }
    // SAFETY: as above.
    unsafe { std::env::set_var("PATH", "/usr/sbin:/usr/bin:/sbin:/bin") };
}

fn run(request: Request, sudo_uid: Option<String>, sudo_gid: Option<String>) -> Result<()> {
    ensure!(
        rustix::process::geteuid().is_root() && rustix::process::getuid().is_root(),
        "dataset-root runs only as root, through sudo from dataset"
    );
    let owner: u32 = sudo_uid
        .context("dataset-root runs only through sudo from dataset")?
        .parse()
        .context("invalid SUDO_UID")?;
    let readers: u32 = sudo_gid
        .context("dataset-root runs only through sudo from dataset")?
        .parse()
        .context("invalid SUDO_GID")?;
    root::require_host_namespace()?;
    // The registry names its owner; only that user's dataset may ask.
    let cfg = Config::read(Path::new(REGISTRY), 0, owner)?;
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let mut storage = System::new(Native::system());
    root::execute(
        request.action,
        &cfg,
        Path::new(DIR),
        0,
        readers,
        &mut storage,
        Input {
            prompt: &|root| {
                // Without a terminal, systemd-ask-password would wait on agents.
                ensure!(
                    std::io::stdin().is_terminal(),
                    "--key prompt needs a terminal and a text key for load-key"
                );
                KeyBytes::from_prompt(Path::new("/usr/bin/systemd-ask-password"), root)
            },
            stdin: &|| {
                ensure!(
                    !std::io::stdin().is_terminal(),
                    "--key stdin needs redirected input"
                );
                KeyBytes::from_stdin()
            },
            terminal_output: std::io::stdout().is_terminal(),
        },
    )
}

fn main() -> ExitCode {
    let sudo_uid = std::env::var("SUDO_UID").ok();
    let sudo_gid = std::env::var("SUDO_GID").ok();
    clean_environment();
    match run(Request::parse(), sudo_uid, sudo_gid) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("dataset: {why:#}");
            ExitCode::from(2)
        }
    }
}
