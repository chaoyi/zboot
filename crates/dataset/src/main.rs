//! Open and release declared dataset trees through the installed storage helper.

mod custody;
mod key;
mod native;

use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use key::KeyBytes;
use native::{Native, Source};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{IsTerminal, Read},
    os::unix::{fs::MetadataExt, io::AsFd},
    path::{Path, PathBuf},
    process::ExitCode,
};

#[derive(Parser)]
#[command(about = "Open and release declared encrypted datasets", version)]
struct Cli {
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Make the declared filesystems available and record this holder.
    Open {
        #[arg(long)]
        key: Option<Key>,
        /// Only take a hold on a fully open tree. Never load a key or mount.
        #[arg(long, conflicts_with_all = ["key", "all", "login"])]
        if_open: bool,
        /// Open declared pass-backed datasets with enrolled keys.
        #[arg(long, conflicts_with_all = ["key", "names", "login", "expect_root"])]
        all: bool,
        #[command(flatten)]
        selection: Selection,
    },
    /// Give back this named hold. The last holder releases acquired resources.
    Close {
        #[command(flatten)]
        selection: Selection,
    },
    /// Show one physical state (0 open, 1 closed, 2 uncertain), or list states and holders.
    Status { name: Option<String> },
}

#[derive(Args)]
struct Selection {
    /// Use the configured login set.
    #[arg(long, conflicts_with_all = ["names", "holder", "expect_root"])]
    login: bool,
    /// Holder name, defaults to login for configured data.
    #[arg(long = "as")]
    holder: Option<String>,
    /// Require this exact root for a single named data operation.
    #[arg(long, requires = "holder")]
    expect_root: Option<String>,
    #[arg(value_name = "NAME")]
    names: Vec<String>,
}

#[derive(Clone, Copy, ValueEnum)]
enum Key {
    Prompt,
    Stdin,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tree {
    root: String,
    mounts: Vec<String>,
    #[serde(default)]
    readonly_mounts: Vec<String>,
}

// The policy fields are configuration only. Receipts continue to contain Tree.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DatasetConfig {
    root: String,
    mounts: Vec<String>,
    #[serde(default)]
    readonly_mounts: Vec<String>,
    password: Option<String>,
    #[serde(default)]
    login: bool,
}

#[derive(Deserialize)]
#[serde(from = "DatasetConfig")]
struct Dataset {
    tree: Tree,
    password: Option<String>,
    login: bool,
}

impl From<DatasetConfig> for Dataset {
    fn from(c: DatasetConfig) -> Self {
        Self {
            tree: Tree {
                root: c.root,
                mounts: c.mounts,
                readonly_mounts: c.readonly_mounts,
            },
            password: c.password,
            login: c.login,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u32,
    owner_uid: u32,
    datasets: BTreeMap<String, Dataset>,
}

fn label(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 128
            && value.starts_with(|c: char| c.is_ascii_alphanumeric())
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "invalid dataset or holder label"
    );
    Ok(())
}

fn within(name: &str, root: &str) -> bool {
    name == root
        || name
            .strip_prefix(root)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

impl Config {
    fn read(path: &Path, trusted_uid: u32, caller_uid: u32) -> Result<Self> {
        let parent = path.parent().context("missing mapping directory")?;
        let directory = std::fs::symlink_metadata(parent)?;
        ensure!(
            directory.is_dir() && directory.uid() == trusted_uid && directory.mode() & 0o022 == 0,
            "dataset mapping directory is not protected"
        );
        let file = custody::open_file(path, false)?;
        let m = file.metadata()?;
        ensure!(
            m.is_file()
                && m.uid() == trusted_uid
                && m.mode() & 0o022 == 0
                && m.len() <= 1024 * 1024,
            "dataset mapping is not a protected regular file"
        );
        let cfg: Self = serde_json::from_reader(file).context("invalid dataset mapping")?;
        ensure!(
            cfg.version == 1 && cfg.owner_uid == caller_uid,
            "unsupported mapping version or caller is not the declared owner"
        );
        let mut roots = Vec::new();
        for (name, entry) in &cfg.datasets {
            let tree = &entry.tree;
            ensure!(
                !entry.login || entry.password.is_some(),
                "login dataset needs a configured pass entry"
            );
            if let Some(password) = &entry.password {
                ensure!(
                    name != "secrets" && tree.root.rsplit('/').next() == Some(name.as_str()),
                    "pass-backed names must identify their non-vault root"
                );
                label(
                    password
                        .strip_prefix("zfs/")
                        .context("invalid dataset pass entry")?,
                )?;
            }
            label(name)?;
            zfs_tools::engine::validate_dataset_name(&tree.root)?;
            ensure!(
                tree.root.contains('/') && !tree.root.chars().any(char::is_whitespace),
                "a declared root must be a filesystem below a pool"
            );
            ensure!(
                !roots
                    .iter()
                    .any(|r: &&String| within(r, &tree.root) || within(&tree.root, r)),
                "declared dataset trees overlap"
            );
            roots.push(&tree.root);
            let mut names = BTreeSet::new();
            for mount in &tree.mounts {
                zfs_tools::engine::validate_dataset_name(mount)?;
                ensure!(
                    !mount.chars().any(char::is_whitespace)
                        && within(mount, &tree.root)
                        && names.insert(mount),
                    "invalid or repeated member of {}",
                    tree.root
                );
            }
            let readonly: BTreeSet<_> = tree.readonly_mounts.iter().collect();
            ensure!(
                readonly.len() == tree.readonly_mounts.len() && readonly.is_subset(&names),
                "readonly_mounts must be distinct declared mounts"
            );
        }
        Ok(cfg)
    }
}

fn input(key: Key) -> Result<Source> {
    let stdin = std::io::stdin();
    match key {
        Key::Prompt => Ok(Source::Prompt {
            terminal: stdin.is_terminal(),
        }),
        Key::Stdin => {
            ensure!(!stdin.is_terminal(), "--key stdin needs redirected input");
            piped_key(File::from(stdin.as_fd().try_clone_to_owned()?))
        }
    }
}

fn piped_key(reader: impl Read) -> Result<Source> {
    Ok(Source::Stdin(KeyBytes::read(reader)?))
}

fn run(cli: Cli) -> Result<u8> {
    let uid = rustix::process::getuid().as_raw();
    ensure!(
        uid != 0 && rustix::process::geteuid().as_raw() == uid,
        "dataset must run as its ordinary caller"
    );
    let cfg = Config::read(Path::new("/etc/zfs-tools/datasets.json"), 0, uid)?;
    let runtime = PathBuf::from(format!("/run/user/{uid}"));
    let callback = cli.action.uses_callback_environment();
    let required = if callback {
        match std::env::var("SAFE_REQUIRE_CLOSED") {
            Err(std::env::VarError::NotPresent) => false,
            Ok(v) if v == "1" => true,
            _ => bail!("SAFE_REQUIRE_CLOSED must be 1 when present"),
        }
    } else {
        false
    };
    execute(
        cli.action,
        &cfg,
        &runtime,
        uid,
        &Native::system(),
        required,
        input,
    )
}

fn hold_name(holder: &str, instance: Option<&str>) -> Result<String> {
    label(holder)?;
    match instance {
        Some(id) => {
            label(id)?;
            Ok(format!("{holder}@{id}"))
        }
        None => Ok(holder.to_owned()),
    }
}

impl Action {
    fn uses_callback_environment(&self) -> bool {
        match self {
            Self::Open { selection, .. } | Self::Close { selection } => {
                selection.holder.is_some() && selection.expect_root.is_none()
            }
            _ => false,
        }
    }
}

impl Selection {
    fn entries<'a>(&self, cfg: &'a Config, all: bool) -> Result<Vec<(&'a str, &'a Dataset)>> {
        let mut entries = Vec::new();
        if all {
            let store = std::env::var_os("PASSWORD_STORE_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".password-store"))
                })
                .context("cannot locate password store")?;
            // Inspect enrolled names only. No decryption or pass invocation is needed to select the group.
            ensure!(
                store.join("zfs").is_dir(),
                "dataset password store is unavailable"
            );
            for (name, entry) in &cfg.datasets {
                if let Some(password) = &entry.password {
                    let path = store.join(format!("{password}.gpg"));
                    if path.try_exists()? && path.metadata()?.is_file() {
                        entries.push((name.as_str(), entry));
                    }
                }
            }
        } else if self.login {
            entries.extend(
                cfg.datasets
                    .iter()
                    .filter(|(_, entry)| entry.login)
                    .map(|(name, entry)| (name.as_str(), entry)),
            );
        } else {
            ensure!(
                !self.names.is_empty(),
                "select at least one dataset or --login"
            );
            let mut seen = BTreeSet::new();
            for name in &self.names {
                let (label, entry) = cfg
                    .datasets
                    .get_key_value(name)
                    .context("unknown dataset label")?;
                if seen.insert(label) {
                    entries.push((label.as_str(), entry));
                }
            }
        }
        if let Some(root) = &self.expect_root {
            ensure!(
                self.names.len() == 1 && entries[0].1.tree.root == *root,
                "expected root differs from the named dataset"
            );
        }
        Ok(entries)
    }
}

fn execute(
    action: Action,
    cfg: &Config,
    runtime: &Path,
    uid: u32,
    native: &Native,
    required: bool,
    read: impl Fn(Key) -> Result<Source>,
) -> Result<u8> {
    let instance = if action.uses_callback_environment() {
        match std::env::var("SAFE_HOLD_ID") {
            Ok(id) => Some(id),
            Err(std::env::VarError::NotPresent) => None,
            Err(_) => bail!("invalid SAFE_HOLD_ID"),
        }
    } else {
        None
    };
    match action {
        Action::Open {
            key,
            if_open,
            all,
            selection,
        } => {
            let entries = selection.entries(cfg, all)?;
            if key.is_some() {
                ensure!(
                    selection.holder.is_some()
                        && selection.names.len() == 1
                        && selection.expect_root.is_none(),
                    "--key requires one explicit dataset and --as HOLDER"
                );
            } else {
                ensure!(
                    entries.iter().all(|(_, e)| e.password.is_some()),
                    "a named open requires a configured dataset pass entry"
                );
            }
            ensure!(
                !if_open || selection.names.len() == 1,
                "--if-open requires one named dataset"
            );
            ensure!(
                !required || matches!(key, Some(Key::Prompt)),
                "a fresh open requires --key prompt"
            );
            let holder = hold_name(
                selection.holder.as_deref().unwrap_or("login"),
                instance.as_deref(),
            )?;
            for (name, entry) in entries {
                let store = custody::Store::lock(runtime, uid, name)?;
                let request = match key {
                    Some(key) => custody::OpenKey::Explicit(read(key)?),
                    None if if_open => custody::OpenKey::IfOpen,
                    None => custody::OpenKey::Pass(
                        entry
                            .password
                            .as_deref()
                            .context("no configured dataset key")?,
                    ),
                };
                custody::open(&store, native, &entry.tree, &holder, required, request)
                    .map_err(|e| anyhow::anyhow!("opening {name}: {e:#}"))?;
            }
            Ok(0)
        }
        Action::Close { selection } => {
            let entries = selection.entries(cfg, false)?;
            if selection.holder.is_some() && selection.expect_root.is_none() {
                ensure!(
                    selection.names.len() == 1,
                    "explicit close requires one named dataset"
                );
            }
            let holder = hold_name(
                selection.holder.as_deref().unwrap_or("login"),
                instance.as_deref(),
            )?;
            let mut failures = Vec::new();
            for (name, entry) in entries {
                let close = || -> Result<()> {
                    let store = custody::Store::lock(runtime, uid, name)?;
                    custody::close(&store, native, &entry.tree, &holder)?;
                    if selection.holder.is_none() || selection.expect_root.is_some() {
                        let (state, _) = dataset_status(&store, native, &entry.tree)?;
                        if state == "open" {
                            eprintln!("{name}: released {holder}; storage remains open");
                        }
                    }
                    Ok(())
                };
                if let Err(e) = close() {
                    failures.push(format!("{name}: {e:#}"));
                }
            }
            ensure!(failures.is_empty(), "{}", failures.join("; "));
            Ok(0)
        }
        Action::Status { name: Some(name) } => {
            let entry = cfg.datasets.get(&name).context("unknown dataset label")?;
            let (state, _) = dataset_status(
                &custody::Store::lock(runtime, uid, &name)?,
                native,
                &entry.tree,
            )?;
            println!("{state}");
            Ok(u8::from(state == "closed"))
        }
        Action::Status { name: None } => {
            let mut code = 0;
            for (name, entry) in &cfg.datasets {
                let result = custody::Store::lock(runtime, uid, name)
                    .and_then(|store| dataset_status(&store, native, &entry.tree));
                match result {
                    Ok((state, holders)) => println!(
                        "{name}\t{state}\t{}",
                        if holders.is_empty() {
                            "-".into()
                        } else {
                            holders.join(",")
                        }
                    ),
                    Err(error) => {
                        println!("{name}\tuncertain\t-");
                        eprintln!("dataset: {name}: {error:#}");
                        code = 2;
                    }
                }
            }
            Ok(code)
        }
    }
}

fn dataset_status(
    store: &custody::Store,
    native: &Native,
    tree: &Tree,
) -> Result<(&'static str, Vec<String>)> {
    let view = native.observe(tree)?;
    let receipt = store.read(tree, &view)?;
    let mut holders = Vec::new();
    if let Some(r) = receipt {
        ensure!(
            !r.transitioning(),
            "a dataset operation is unfinished; inspect the named hold and retry"
        );
        r.verify(&view)?;
        ensure!(
            view.open(tree),
            "a held tree changed outside dataset; receipt retained"
        );
        holders.extend(r.holders);
    }
    if view.open(tree) {
        Ok(("open", holders))
    } else if view.closed() {
        Ok(("closed", holders))
    } else {
        bail!("partly open: the key and declared mounts are not in a complete state")
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => ExitCode::from(code),
        Err(why) => {
            eprintln!("dataset: {why:#}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests;
