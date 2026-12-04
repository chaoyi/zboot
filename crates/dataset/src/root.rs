//! The root half: one hold operation on one declared tree, for the owner
//! that `dataset` runs as. A key is read or asked for before any lock is
//! taken; every change happens under the receipt lock and the host's
//! writer lock.

use crate::{
    config::{self, Config},
    custody::{self, OpenKey, Storage, Store},
    image,
    key::KeyBytes,
};
use anyhow::{Context, Result, anyhow, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use std::{fs, os::unix::fs::MetadataExt, path::Path};

/// The installed root half. `dataset` runs it through `sudo -n`.
pub const PROGRAM: &str = "/usr/libexec/dataset-root";

#[derive(Parser)]
#[command(
    about = "dataset's root half: one hold operation on one declared tree",
    version
)]
pub struct Request {
    #[command(subcommand)]
    pub action: Action,
}

#[derive(Subcommand)]
pub enum Action {
    Open {
        name: String,
        #[arg(long = "as")]
        holder: String,
        #[arg(long)]
        expect_root: Option<String>,
        /// Join a fully open tree only.
        #[arg(long, conflicts_with_all = ["key", "pass"])]
        if_open: bool,
        /// Open under the configured pass entry's policy; its key, when the
        /// caller read one, arrives with --key stdin.
        #[arg(long)]
        pass: bool,
        #[arg(long)]
        key: Option<Key>,
        /// The incarnation a key on stdin was collected for, as `dataset`
        /// observed it before reading the key.
        #[arg(long)]
        key_for: Option<String>,
        /// Recovery: require a closed tree, no hold, and a prompted key.
        #[arg(long)]
        require_closed: bool,
    },
    Close {
        name: String,
        #[arg(long = "as")]
        holder: String,
        #[arg(long)]
        expect_root: Option<String>,
    },
    /// Write a raw recursive image of a fresh snapshot to standard output.
    Image {
        name: String,
        #[arg(long)]
        expect_root: Option<String>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Key {
    Prompt,
    Stdin,
}

/// Where the root half takes its key input from.
pub struct Input<'a> {
    pub prompt: &'a dyn Fn(&str) -> Result<KeyBytes>,
    pub stdin: &'a dyn Fn() -> Result<KeyBytes>,
    /// Whether standard output is a terminal, which an image refuses.
    pub terminal_output: bool,
}

/// `owner` owns the receipts; `readers` is the declared owner's group,
/// which alone may take status's shared lock.
#[allow(clippy::too_many_arguments)]
pub fn execute(
    action: Action,
    cfg: &Config,
    store_dir: &Path,
    owner: u32,
    readers: u32,
    storage: &mut dyn Storage,
    input: Input<'_>,
) -> Result<()> {
    match action {
        Action::Open {
            name,
            holder,
            expect_root,
            if_open,
            pass,
            key,
            key_for,
            require_closed,
        } => {
            config::holder(&holder)?;
            let (label, entry) = cfg.entry(&name)?;
            let tree = &entry.tree;
            ensure!(
                expect_root.is_none_or(|root| root == tree.root),
                "expected root differs from the named dataset"
            );
            ensure!(
                !pass || key != Some(Key::Prompt),
                "a pass-backed open takes its key on stdin"
            );
            ensure!(
                !require_closed || key == Some(Key::Prompt),
                "a fresh open requires --key prompt"
            );
            ensure!(
                key_for.is_none() || key == Some(Key::Stdin),
                "--key-for describes a key on stdin"
            );
            // Read a supplied key and ask for a prompted one before taking any
            // lock, so a key wait never holds off another tree's close. Custody
            // re-observes under the locks; the key binds to what was seen here.
            let supplied = match key {
                Some(Key::Stdin) => Some((input.stdin)()?),
                _ => None,
            };
            let view = storage.observe(tree)?;
            let mut collected_for = key_for;
            let key = if key == Some(Key::Prompt) && !view.key {
                // Custody repeats this under the lock; here it spares a needless prompt.
                let held = Store::reader(store_dir, owner, label)
                    .and_then(|store| store.read(tree, &view))
                    .is_ok_and(|receipt| receipt.is_some());
                ensure!(
                    !require_closed || (view.closed() && !held),
                    "a fresh prompt requires a positively closed dataset and no existing hold"
                );
                ensure!(
                    view.key_format != "raw",
                    "--key prompt needs a text key for load-key"
                );
                collected_for = Some(view.key_target(tree));
                Some((input.prompt)(&tree.root)?)
            } else {
                supplied
            };
            let store = Store::lock(store_dir, owner, readers, label)?;
            storage.lock(&format!("dataset open {label}"))?;
            let request = if if_open {
                OpenKey::IfOpen
            } else if pass {
                OpenKey::Pass(key)
            } else {
                OpenKey::Explicit(key)
            };
            custody::open(
                &store,
                storage,
                tree,
                &holder,
                require_closed,
                request,
                collected_for.as_deref(),
            )
            .map_err(|e| anyhow!("opening {label}: {e:#}"))
        }
        Action::Close {
            name,
            holder,
            expect_root,
        } => {
            config::holder(&holder)?;
            let (label, entry) = cfg.entry(&name)?;
            let tree = &entry.tree;
            ensure!(
                expect_root.is_none_or(|root| root == tree.root),
                "expected root differs from the named dataset"
            );
            let store = Store::lock(store_dir, owner, readers, label)?;
            storage.lock(&format!("dataset close {label}"))?;
            custody::close(&store, storage, tree, &holder)
                .map_err(|e| anyhow!("closing {label}: {e:#}"))?;
            let view = storage
                .observe(tree)
                .with_context(|| format!("released {holder}, but {label} could not be observed"))?;
            if view.key {
                eprintln!("dataset: {label}: released {holder}; storage remains open");
            }
            Ok(())
        }
        Action::Image { name, expect_root } => {
            let (label, entry) = cfg.entry(&name)?;
            let tree = &entry.tree;
            ensure!(
                expect_root.is_none_or(|root| root == tree.root),
                "expected root differs from the named dataset"
            );
            ensure!(
                !input.terminal_output,
                "an image is a raw stream: redirect standard output to its reader"
            );
            let snapshot = image::snapshot_name(std::time::SystemTime::now())?;
            image::image(storage, tree, label, &snapshot)
                .map(drop)
                .map_err(|e| anyhow!("imaging {label}: {e:#}"))
        }
    }
}

/// Refuse to run outside the host's mount namespace. Mounts made in a
/// private copy are invisible to the host, and a close from the host could
/// never release them.
pub fn require_host_namespace() -> Result<()> {
    let id = |path: &str| -> Result<(u64, u64)> {
        let meta = fs::metadata(path).with_context(|| format!("reading {path}"))?;
        Ok((meta.dev(), meta.ino()))
    };
    ensure!(
        id("/proc/self/ns/mnt")? == id("/proc/1/ns/mnt")?,
        "dataset changes storage only from the host's mount namespace"
    );
    Ok(())
}
