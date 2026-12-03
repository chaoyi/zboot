//! Serialize one declared tree and record each effect before calling its helper.

use crate::{
    Tree,
    native::{Identity, Native, Source, View},
    within,
};
use anyhow::{Context, Result, bail, ensure};
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

pub fn open_file(path: &Path, create: bool) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(create)
        .create(create)
        .truncate(false)
        .mode(0o600)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)
}

pub struct Store {
    dir: PathBuf,
    path: PathBuf,
    _lock: File,
}

impl Store {
    pub fn lock(runtime: &Path, uid: u32, name: &str) -> Result<Self> {
        let private = |dir: &Path| -> Result<()> {
            let m = fs::symlink_metadata(dir)?;
            ensure!(
                m.is_dir() && m.uid() == uid && m.mode() & 0o077 == 0,
                "{} must be the owner's private runtime directory",
                dir.display()
            );
            Ok(())
        };
        private(runtime)?;
        let dir = runtime.join("dataset");
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            other => other?,
        }
        private(&dir)?;
        // Labels are configuration. Serialize checking the live receipts
        // as well, so a renamed label cannot create another owner for the
        // same physical tree while the old receipt is still live.
        let lock = open_file(&dir.join("holds.lock"), true)?;
        let meta = lock.metadata()?;
        ensure!(
            meta.is_file() && meta.uid() == uid && meta.nlink() == 1,
            "invalid dataset lock file"
        );
        lock.try_lock()
            .context("another operation holds the dataset lock")?;
        Ok(Self {
            path: dir.join(format!("{name}.json")),
            dir,
            _lock: lock,
        })
    }

    pub fn read(&self, tree: &Tree, view: &View) -> Result<Option<Receipt>> {
        for entry in fs::read_dir(&self.dir)? {
            let path = entry?.path();
            if path != self.path && path.extension().is_some_and(|e| e == "json") {
                let other = Self::read_receipt(open_file(&path, false)?)?;
                ensure!(
                    !within(&other.tree.root, &tree.root)
                        && !within(&tree.root, &other.tree.root)
                        && !other.ids.values().any(|held| view
                            .ids
                            .values()
                            .any(|current| current.same_filesystem(held))),
                    "an existing receipt under a different label covers {}; restore that mapping first",
                    tree.root
                );
            }
        }
        let file = match open_file(&self.path, false) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let receipt = Self::read_receipt(file)?;
        ensure!(
            &receipt.tree == tree && receipt.ids == view.ids,
            "dataset identity, mount properties or mapping changed since the hold; receipt retained"
        );
        Ok(Some(receipt))
    }

    fn read_receipt(file: File) -> Result<Receipt> {
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.len() <= 4 * 1024 * 1024,
            "invalid dataset receipt"
        );
        let receipt: Receipt =
            serde_json::from_reader(file).context("unreadable dataset receipt")?;
        ensure!(receipt.version == 1, "unsupported dataset receipt version");
        Ok(receipt)
    }

    fn save(&self, receipt: &Receipt) -> Result<()> {
        let next = self.path.with_extension("new");
        // Only the non-authoritative pre-rename file can survive a crash.
        match fs::remove_file(&next) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            other => other?,
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&next)?;
        serde_json::to_writer(&mut file, receipt)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        fs::rename(next, &self.path)?;
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    fn end(&self) -> Result<()> {
        fs::remove_file(&self.path)?;
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Opening,
    Held,
    Closing,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Step {
    Load,
    Mount(String),
    Unmount(String),
    Unload,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    version: u32,
    tree: Tree,
    ids: BTreeMap<String, Identity>,
    pub holders: BTreeSet<String>,
    phase: Phase,
    pending: Option<Step>,
    owns_key: bool,
    mounts: BTreeMap<String, u64>,
}

impl Receipt {
    pub fn transitioning(&self) -> bool {
        self.phase != Phase::Held || self.pending.is_some()
    }

    pub fn verify(&self, view: &View) -> Result<()> {
        ensure!(
            self.ids == view.ids,
            "dataset identity changed; receipt retained"
        );
        ensure!(
            !self.owns_key || view.key,
            "acquired key changed outside dataset; receipt retained"
        );
        for (name, id) in &self.mounts {
            ensure!(
                view.mounted.get(name) == Some(id),
                "acquired mount of {name} changed outside dataset; receipt retained"
            );
        }
        Ok(())
    }

    /// After a lost caller, a completed release is safe to recognize. An
    /// acquired resource with no confirmed receipt is treated as preopened:
    /// another program might have opened it. Never close it on this evidence.
    fn reconcile(&mut self, store: &Store, view: &View) -> Result<()> {
        if let Some(step) = &self.pending {
            match step {
                Step::Load if view.key => (),
                Step::Mount(name) if view.mounted.contains_key(name) => (),
                Step::Unload if !view.key => self.owns_key = false,
                Step::Unmount(name) if !view.mounted.contains_key(name) => {
                    self.mounts.remove(name);
                }
                other => bail!(
                    "unfinished storage call {other:?}; confirm its helper has ended and inspect {}; no resources released",
                    store.path.display()
                ),
            }
            self.pending = None;
            store.save(self)?;
        }
        self.verify(view)
    }

    fn apply(
        &mut self,
        store: &Store,
        native: &Native,
        step: Step,
        source: Option<&Source>,
    ) -> Result<()> {
        let before = native.observe(&self.tree)?;
        self.verify(&before)?;
        let (verb, name) = match &step {
            Step::Load => {
                ensure!(!before.key, "key changed before acquisition");
                let verb = match source.context("missing key source")? {
                    Source::Prompt { .. } => "load-prompt",
                    Source::Stdin(_) => "load-stdin",
                };
                (verb, &self.tree.root)
            }
            Step::Mount(name) => {
                ensure!(
                    before.key && !before.mounted.contains_key(name),
                    "mount changed before acquisition"
                );
                (
                    if self.tree.readonly_mounts.contains(name) {
                        "mount-readonly"
                    } else {
                        "mount"
                    },
                    name,
                )
            }
            Step::Unmount(name) => {
                ensure!(
                    self.mounts.contains_key(name),
                    "refusing to release an unowned mount"
                );
                ("unmount", name)
            }
            Step::Unload => {
                ensure!(
                    self.owns_key && before.key && before.mounted.is_empty(),
                    "a mount still holds the key; it was left available"
                );
                ("unload-key", &self.tree.root)
            }
        };
        self.pending = Some(step.clone());
        store.save(self)?;
        let effect = native.effect(verb, name, &self.tree, &before, source);
        let after = native
            .observe(&self.tree)
            .context("could not confirm the storage effect; receipt retained")?;
        ensure!(
            after.ids == self.ids,
            "dataset identity changed during helper call; receipt retained"
        );
        if after.key == before.key && after.mounted == before.mounted {
            // The helper returned and no effect occurred (for example, busy).
            self.pending = None;
            store.save(self)?;
            effect?;
            bail!("{verb} did not reach its required state");
        }
        let acquired_id =
            effect.context("the storage helper failed after state changed; receipt retained")?;
        let mut expected = before.mounted;
        let mut key = before.key;
        match &step {
            Step::Load => key = true,
            Step::Unload => key = false,
            Step::Mount(name) => {
                ensure!(
                    acquired_id.as_ref() == after.mounted.get(name),
                    "the verified mount differs from the helper's acquisition; receipt retained"
                );
                expected.insert(
                    name.clone(),
                    *after.mounted.get(name).context("mount did not appear")?,
                );
            }
            Step::Unmount(name) => {
                expected.remove(name);
            }
        }
        ensure!(
            expected == after.mounted && key == after.key,
            "unexpected storage change; receipt retained"
        );
        match step {
            Step::Load => self.owns_key = true,
            Step::Unload => self.owns_key = false,
            Step::Mount(name) => {
                self.mounts.insert(name.clone(), after.mounted[&name]);
            }
            Step::Unmount(name) => {
                self.mounts.remove(&name);
            }
        }
        self.pending = None;
        store.save(self)
    }
}

pub enum OpenKey<'a> {
    Explicit(Source),
    Pass(&'a str),
    IfOpen,
}

pub fn open(
    store: &Store,
    native: &Native,
    tree: &Tree,
    holder: &str,
    required: bool,
    request: OpenKey,
) -> Result<()> {
    let view = native.observe(tree)?;
    let receipt = store.read(tree, &view)?;
    ensure!(
        !required || (receipt.is_none() && view.closed()),
        "a fresh prompt requires a positively closed dataset and no existing hold"
    );
    let source = match request {
        OpenKey::Explicit(source) => Some(source),
        OpenKey::IfOpen => {
            ensure!(
                view.open(tree) && receipt.as_ref().is_none_or(|r| !r.transitioning()),
                "join requires a fully open dataset with no pending operation"
            );
            None
        }
        OpenKey::Pass(entry) => {
            if let Some(r) = &receipt {
                r.verify(&view)?;
                ensure!(
                    !r.transitioning() || (r.phase == Phase::Opening && r.holders.contains(holder)),
                    "another holder's transition has to finish first"
                );
                ensure!(
                    r.phase != Phase::Held || view.open(tree),
                    "a held tree changed outside dataset; receipt retained"
                );
            } else {
                ensure!(
                    view.closed() || view.open(tree),
                    "partly open dataset; inspect before continuing"
                );
            }
            if view.key {
                None
            } else {
                let key = crate::key::KeyBytes::from_pass(&native.pass, entry)?;
                let after = native.observe(tree)?;
                ensure!(
                    after.ids == view.ids
                        && after.key == view.key
                        && after.mounted == view.mounted
                        && after.key_format == view.key_format,
                    "dataset changed while obtaining its key"
                );
                Some(Source::Stdin(key))
            }
        }
    };
    if let Some(source) = &source {
        source.check(&view.key_format, !view.key)?;
    }
    let mut r = match receipt {
        Some(mut r) => {
            r.reconcile(store, &view)?;
            if r.phase == Phase::Held {
                ensure!(
                    view.open(tree),
                    "a held tree changed outside dataset; receipt retained"
                );
                if r.holders.insert(holder.into()) {
                    store.save(&r)?;
                }
                return Ok(());
            }
            ensure!(
                r.phase == Phase::Opening && r.holders.contains(holder),
                "another holder's transition has to finish first"
            );
            r
        }
        None => {
            let r = Receipt {
                version: 1,
                tree: tree.clone(),
                ids: view.ids.clone(),
                holders: BTreeSet::from([holder.into()]),
                phase: Phase::Opening,
                pending: None,
                owns_key: false,
                mounts: BTreeMap::new(),
            };
            store.save(&r)?;
            r
        }
    };
    if !view.key {
        r.apply(store, native, Step::Load, source.as_ref())?;
    }
    drop(source);
    // A parent mount must be present before a child that lives beneath it.
    let mut names = tree.mounts.clone();
    names.sort_by_key(|name| Path::new(&r.ids[name].point).components().count());
    for name in names {
        if !view.mounted.contains_key(&name) {
            r.apply(store, native, Step::Mount(name), None)?;
        }
    }
    let done = native.observe(tree)?;
    r.verify(&done)?;
    ensure!(done.open(tree), "dataset did not become completely open");
    r.phase = Phase::Held;
    store.save(&r)
}

pub fn close(store: &Store, native: &Native, tree: &Tree, holder: &str) -> Result<()> {
    let view = native.observe(tree)?;
    let Some(mut r) = store.read(tree, &view)? else {
        return Ok(());
    };
    if !r.holders.contains(holder) {
        return Ok(());
    }
    r.reconcile(store, &view)?;
    if r.holders.len() > 1 {
        ensure!(
            r.phase == Phase::Held,
            "unfinished shared hold; receipt retained"
        );
        r.holders.remove(holder);
        return store.save(&r);
    }
    r.phase = Phase::Closing;
    store.save(&r)?;
    let mut mounts: Vec<_> = r.mounts.keys().cloned().collect();
    mounts
        .sort_by_key(|name| std::cmp::Reverse(Path::new(&r.ids[name].point).components().count()));
    for name in mounts {
        r.apply(store, native, Step::Unmount(name), None)?;
    }
    if r.owns_key {
        r.apply(store, native, Step::Unload, None)?;
    }
    store.end()
}
