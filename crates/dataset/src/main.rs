//! Open and release declared dataset trees. This command runs as the declared
//! owner; its root half, `dataset-root`, makes every storage change.

use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Parser, Subcommand, ValueEnum};
use dataset::{
    config::{self, Config, Dataset, REGISTRY, Tree},
    custody::{self, Store},
    key::KeyBytes,
    observe::Native,
    root,
};
use std::{
    collections::BTreeSet,
    fs,
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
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
    /// Snapshot the whole tree now (NAME's root @image-UTC, kept) and write
    /// its raw recursive send stream to standard output, which must not be
    /// a terminal. Open or closed, no key is needed.
    Image {
        /// Require this exact root.
        #[arg(long)]
        expect_root: Option<String>,
        name: String,
    },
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

/// One root-half operation. The root half reports its own failure.
trait Privileged {
    fn run(&mut self, args: &[String], key: Option<&KeyBytes>) -> Result<()>;
}

/// The installed root half, through `sudo -n`.
struct Sudo;

impl Privileged for Sudo {
    fn run(&mut self, args: &[String], key: Option<&KeyBytes>) -> Result<()> {
        let mut cmd = Command::new("/usr/bin/sudo");
        cmd.args(["-n", "--", root::PROGRAM]).args(args);
        // Without a supplied key, the root half may ask on this terminal.
        cmd.stdin(if key.is_some() {
            Stdio::piped()
        } else {
            Stdio::inherit()
        });
        let mut child = zfs_tools::engine::native::announced(&mut cmd)
            .spawn()
            .context("starting the dataset root half")?;
        let written = match key {
            Some(bytes) => child
                .stdin
                .take()
                .context("missing root half pipe")?
                .write_all(bytes),
            None => Ok(()),
        };
        // sudo or the root half prints its own refusal; a broken pipe after
        // that refusal is not the cause.
        if !child.wait()?.success() {
            return Err(Reported.into());
        }
        written.context("passing the key to the root half")
    }
}

/// The root half has already printed why it failed.
#[derive(Debug)]
struct Reported;
impl std::fmt::Display for Reported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the root half failed")
    }
}
impl std::error::Error for Reported {}

struct Front<'a> {
    cfg: &'a Config,
    native: &'a Native,
    pass: &'a Path,
    store_dir: &'a Path,
    /// The owner of the root half's receipts.
    store_owner: u32,
    privileged: &'a mut dyn Privileged,
    /// Whether standard input is a terminal.
    terminal: bool,
    /// Whether standard output is a terminal.
    terminal_output: bool,
    stdin: &'a dyn Fn() -> Result<KeyBytes>,
}

fn hold_name(holder: &str, instance: Option<&str>) -> Result<String> {
    config::label(holder)?;
    match instance {
        Some(id) => {
            config::label(id)?;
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
                let (label, entry) = cfg.entry(name)?;
                if seen.insert(label) {
                    entries.push((label, entry));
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

    /// The root half's selection arguments for one entry.
    fn args(&self, verb: &str, name: &str, holder: &str) -> Vec<String> {
        let mut args = vec![verb.into(), name.into(), "--as".into(), holder.into()];
        if let Some(root) = &self.expect_root {
            args.extend(["--expect-root".into(), root.clone()]);
        }
        args
    }
}

impl Front<'_> {
    fn execute(&mut self, action: Action, required: bool) -> Result<u8> {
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
                let entries = selection.entries(self.cfg, all)?;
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
                    let mut args = selection.args("open", name, &holder);
                    if required {
                        args.push("--require-closed".into());
                    }
                    let supplied = match key {
                        Some(Key::Prompt) => {
                            args.extend(["--key".into(), "prompt".into()]);
                            None
                        }
                        Some(Key::Stdin) => {
                            ensure!(!self.terminal, "--key stdin needs redirected input");
                            // Bind the key to the incarnation seen before it was read.
                            let target = self.native.observe(&entry.tree)?.key_target(&entry.tree);
                            args.extend([
                                "--key".into(),
                                "stdin".into(),
                                "--key-for".into(),
                                target,
                            ]);
                            Some((self.stdin)()?)
                        }
                        None if if_open => {
                            args.push("--if-open".into());
                            None
                        }
                        None => {
                            args.push("--pass".into());
                            self.pass_key(entry, &mut args)?
                        }
                    };
                    self.privileged
                        .run(&args, supplied.as_ref())
                        .map_err(|e| annotate(e, "opening", name))?;
                }
                Ok(0)
            }
            Action::Close { selection } => {
                let entries = selection.entries(self.cfg, false)?;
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
                for (name, _) in entries {
                    if let Err(e) = self
                        .privileged
                        .run(&selection.args("close", name, &holder), None)
                    {
                        failures.push(annotate(e, "closing", name));
                    }
                }
                match failures.len() {
                    0 => Ok(0),
                    1 => Err(failures.remove(0)),
                    _ if failures.iter().all(|e| e.is::<Reported>()) => Err(Reported.into()),
                    _ => bail!(
                        "{}",
                        failures
                            .iter()
                            .map(|e| format!("{e:#}"))
                            .collect::<Vec<_>>()
                            .join("; ")
                    ),
                }
            }
            Action::Image { expect_root, name } => {
                let (label, entry) = self.cfg.entry(&name)?;
                ensure!(
                    expect_root
                        .as_ref()
                        .is_none_or(|root| *root == entry.tree.root),
                    "expected root differs from the named dataset"
                );
                ensure!(
                    !self.terminal_output,
                    "an image is a raw stream: redirect standard output to its reader"
                );
                let mut args = vec!["image".to_owned(), label.to_owned()];
                if let Some(root) = expect_root {
                    args.extend(["--expect-root".into(), root]);
                }
                self.privileged
                    .run(&args, None)
                    .map_err(|e| annotate(e, "imaging", label))?;
                Ok(0)
            }
            Action::Status { name: Some(name) } => {
                let (label, entry) = self.cfg.entry(&name)?;
                let (state, _) = dataset_status(
                    &Store::reader(self.store_dir, self.store_owner, label)?,
                    self.native,
                    &entry.tree,
                )?;
                println!("{state}");
                Ok(u8::from(state == "closed"))
            }
            Action::Status { name: None } => {
                let mut code = 0;
                for (name, entry) in &self.cfg.datasets {
                    let status = Store::reader(self.store_dir, self.store_owner, name)
                        .and_then(|store| dataset_status(&store, self.native, &entry.tree));
                    match status {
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

    /// A closed tree's pass-backed key, read as this user. An already loaded
    /// key needs none; the root half rechecks under its lock.
    /// The root half loads it only into the incarnation observed here.
    fn pass_key(&self, entry: &Dataset, args: &mut Vec<String>) -> Result<Option<KeyBytes>> {
        let view = self.native.observe(&entry.tree)?;
        if view.key {
            return Ok(None);
        }
        let password = entry
            .password
            .as_deref()
            .context("no configured dataset key")?;
        let key = KeyBytes::from_pass(self.pass, password)?;
        args.extend([
            "--key".into(),
            "stdin".into(),
            "--key-for".into(),
            view.key_target(&entry.tree),
        ]);
        Ok(Some(key))
    }
}

/// Name the tree on an error this process produced. The root half's own
/// errors already name it and were printed.
fn annotate(error: anyhow::Error, doing: &str, name: &str) -> anyhow::Error {
    if error.is::<Reported>() {
        error
    } else {
        anyhow::anyhow!("{doing} {name}: {error:#}")
    }
}

fn dataset_status(
    store: &Store,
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

/// The previous `dataset` kept receipts in the caller's runtime directory.
/// The root half cannot see them, so its close would report success while
/// a tree held there stays open.
fn refuse_legacy_receipts(dir: &Path) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        other => other.with_context(|| format!("reading {}", dir.display()))?,
    };
    let mut held = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "json") {
            held.push(path.display().to_string());
        }
    }
    ensure!(
        held.is_empty(),
        "receipts of the previous dataset remain: {}. The trees they hold may still be open; \
         close them with the previous version, or reboot, before using this one",
        held.join(", ")
    );
    Ok(())
}

fn run(cli: Cli) -> Result<u8> {
    let uid = rustix::process::getuid().as_raw();
    ensure!(
        uid != 0 && rustix::process::geteuid().as_raw() == uid,
        "dataset must run as its ordinary caller"
    );
    refuse_legacy_receipts(&PathBuf::from(format!("/run/user/{uid}/dataset")))?;
    let cfg = Config::read(Path::new(REGISTRY), 0, uid)?;
    let required = if cli.action.uses_callback_environment() {
        match std::env::var("SAFE_REQUIRE_CLOSED") {
            Err(std::env::VarError::NotPresent) => false,
            Ok(v) if v == "1" => true,
            _ => bail!("SAFE_REQUIRE_CLOSED must be 1 when present"),
        }
    } else {
        false
    };
    let native = Native::system();
    Front {
        cfg: &cfg,
        native: &native,
        pass: Path::new("/usr/bin/pass"),
        store_dir: Path::new(custody::DIR),
        store_owner: 0,
        privileged: &mut Sudo,
        terminal: std::io::stdin().is_terminal(),
        terminal_output: std::io::stdout().is_terminal(),
        stdin: &KeyBytes::from_stdin,
    }
    .execute(cli.action, required)
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => ExitCode::from(code),
        Err(why) => {
            if !why.is::<Reported>() {
                eprintln!("dataset: {why:#}");
            }
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests;
