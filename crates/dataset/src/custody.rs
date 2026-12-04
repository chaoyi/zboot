//! Custody of named holds on one declared tree. Only the root half changes a
//! receipt or the storage it describes: it records each step before running
//! it under the zfs-tools writer lock, and reads back before it continues.
//! Receipts live under `/run`, so they last exactly as long as a loaded key.

use crate::{
    census,
    config::{Tree, within},
    key::KeyBytes,
    observe::{Identity, View},
};
use anyhow::{Context, Result, bail, ensure};
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions, Permissions, TryLockError},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// The root-owned receipt directory.
pub const DIR: &str = "/run/dataset";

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

/// How long the root half waits for a status reader's shared lock.
const READERS: Duration = Duration::from_secs(3);

/// What a storage call established about its own command.
pub enum Ran {
    /// It exited 0.
    Done,
    /// It never started, or it exited nonzero.
    Failed(anyhow::Error),
    /// Its outcome is unknown: it may have changed state, or may still.
    Unknown(anyhow::Error),
}

/// The storage a custody operation observes and changes.
pub trait Storage {
    /// Observe one tree. Never changes anything.
    fn observe(&mut self, tree: &Tree) -> Result<View>;
    /// Refuse to open a tree that a unit file would also mount or unload.
    fn admit(&mut self, tree: &Tree, view: &View) -> Result<()>;
    /// Take the host's ZFS writer lock for the rest of this process.
    fn lock(&mut self, purpose: &str) -> Result<()>;
    /// Run one step's native command once, under the writer lock. Read
    /// back whatever it reports.
    fn apply(&mut self, tree: &Tree, step: &Step, before: &View, key: Option<&KeyBytes>) -> Ran;
    /// What still mounts a filesystem using the key of `tree`. Only reads.
    fn holders(&mut self, tree: &Tree) -> Result<Vec<String>>;
    /// Release the writer lock; nothing changes storage after this.
    fn unlock(&mut self);
    /// Snapshot every observed member as `@name`, under the writer lock,
    /// admitting the tree's declared read-only members. Returns each
    /// member's new snapshot GUID.
    fn capture(&mut self, tree: &Tree, view: &View, name: &str) -> Result<BTreeMap<String, u64>>;
    /// Each member's `@name` snapshot GUID. Only reads.
    fn points(&mut self, tree: &Tree, name: &str) -> Result<BTreeMap<String, u64>>;
    /// `zfs send --raw -R snapshot` to this process's standard output.
    /// Runs without the writer lock.
    fn send(&mut self, snapshot: &str) -> Result<()>;
}

/// The store's lock: the root half's exclusive one, or a status reader's
/// shared one (none before any operation has created the lock file).
enum Lock {
    Exclusive(#[allow(dead_code)] File),
    Shared(#[allow(dead_code)] Option<File>),
}

pub struct Store {
    dir: PathBuf,
    path: PathBuf,
    owner: u32,
    lock: Lock,
}

impl Store {
    fn protected(dir: &Path, owner: u32) -> Result<()> {
        let m = fs::symlink_metadata(dir)?;
        ensure!(
            m.is_dir() && m.uid() == owner && m.mode() & 0o022 == 0,
            "{} must be a directory only its owner can change",
            dir.display()
        );
        Ok(())
    }

    /// The root half's exclusive store. One operation at a time changes any
    /// receipt, so a renamed label cannot create a second owner for a tree.
    /// Only `readers`, the declared owner's group, may open the lock file:
    /// another account's shared lock could otherwise hold off a close.
    pub fn lock(dir: &Path, owner: u32, readers: u32, name: &str) -> Result<Self> {
        match fs::DirBuilder::new().mode(0o755).create(dir) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            // The owner's status reads receipts whatever the umask.
            Ok(()) => fs::set_permissions(dir, Permissions::from_mode(0o755))?,
            Err(e) => return Err(e.into()),
        }
        Self::protected(dir, owner)?;
        let lock = open_file(&dir.join("holds.lock"), true)?;
        let meta = lock.metadata()?;
        ensure!(
            meta.is_file() && meta.uid() == owner && meta.nlink() == 1,
            "invalid dataset lock file"
        );
        // The declared owner's status opens it to take a shared lock.
        rustix::fs::fchown(&lock, None, Some(rustix::fs::Gid::from_raw(readers)))?;
        lock.set_permissions(Permissions::from_mode(0o640))?;
        // A status reader holds its shared lock only for one observation.
        let start = Instant::now();
        loop {
            match lock.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) if start.elapsed() < READERS => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(TryLockError::WouldBlock) => bail!("another dataset operation is running"),
                Err(TryLockError::Error(e)) => return Err(e.into()),
            }
        }
        Ok(Self {
            path: dir.join(format!("{name}.json")),
            dir: dir.into(),
            owner,
            lock: Lock::Exclusive(lock),
        })
    }

    /// A reader for status. Its shared lock fails while an operation runs,
    /// so a half-finished step never reads as a state.
    pub fn reader(dir: &Path, owner: u32, name: &str) -> Result<Self> {
        let lock = match open_file(&dir.join("holds.lock"), false) {
            Ok(file) => {
                let meta = file.metadata()?;
                ensure!(
                    meta.is_file() && meta.uid() == owner,
                    "invalid dataset lock file"
                );
                match file.try_lock_shared() {
                    Ok(()) => Some(file),
                    Err(TryLockError::WouldBlock) => {
                        bail!("a dataset operation is running; ask again when it finishes")
                    }
                    Err(TryLockError::Error(e)) => return Err(e.into()),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            path: dir.join(format!("{name}.json")),
            dir: dir.into(),
            owner,
            lock: Lock::Shared(lock),
        })
    }

    /// Receipts under every other label.
    fn others(&self) -> Result<Vec<Receipt>> {
        let entries = match fs::read_dir(&self.dir) {
            Err(e)
                if e.kind() == io::ErrorKind::NotFound && matches!(self.lock, Lock::Shared(_)) =>
            {
                return Ok(Vec::new());
            }
            other => other?,
        };
        Self::protected(&self.dir, self.owner)?;
        let mut others = Vec::new();
        for entry in entries {
            let path = entry?.path();
            if path != self.path && path.extension().is_some_and(|e| e == "json") {
                others.push(self.read_receipt(open_file(&path, false)?)?);
            }
        }
        Ok(others)
    }

    pub fn read(&self, tree: &Tree, view: &View) -> Result<Option<Receipt>> {
        for other in self.others()? {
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
        let file = match open_file(&self.path, false) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let receipt = self.read_receipt(file)?;
        ensure!(
            &receipt.tree == tree && receipt.ids == view.ids,
            "dataset identity, mount properties or mapping changed since the hold; receipt retained"
        );
        Ok(Some(receipt))
    }

    fn read_receipt(&self, file: File) -> Result<Receipt> {
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.uid() == self.owner && meta.len() <= 4 * 1024 * 1024,
            "invalid dataset receipt"
        );
        let receipt: Receipt =
            serde_json::from_reader(file).context("unreadable dataset receipt")?;
        ensure!(receipt.version == 1, "unsupported dataset receipt version");
        Ok(receipt)
    }

    fn save(&self, receipt: &Receipt) -> Result<()> {
        ensure!(
            matches!(self.lock, Lock::Exclusive(_)),
            "a reader cannot change a receipt"
        );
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
        // Holders and identities are not secret; the owner's status reads them.
        file.set_permissions(Permissions::from_mode(0o644))?;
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
pub enum Step {
    Load,
    Mount(String),
    Unmount(String),
    Unload,
}

impl Step {
    pub fn verb(&self) -> &'static str {
        match self {
            Self::Load => "load-key",
            Self::Mount(_) => "mount",
            Self::Unmount(_) => "unmount",
            Self::Unload => "unload-key",
        }
    }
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
                    "unfinished storage call {other:?}; confirm that no zfs command it started is still running and inspect {}; no resources released",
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
        storage: &mut dyn Storage,
        step: Step,
        key: Option<&KeyBytes>,
    ) -> Result<()> {
        let before = storage.observe(&self.tree)?;
        self.verify(&before)?;
        match &step {
            Step::Load => {
                ensure!(!before.key, "key changed before acquisition");
                key.context("the key was unloaded since this open began; repeat the open")?
                    .check(&before.key_format)?;
            }
            Step::Mount(name) => {
                ensure!(
                    before.key && !before.mounted.contains_key(name),
                    "mount changed before acquisition"
                );
                ensure!(
                    self.tree.readonly_mounts.contains(name)
                        || before.ids.get(name).is_some_and(|id| !id.readonly()),
                    "{name} is declared writable but its ZFS readonly property is on; it was left unmounted"
                );
            }
            Step::Unmount(name) => {
                ensure!(
                    self.mounts.contains_key(name),
                    "refusing to release an unowned mount"
                );
                if let Some(why) = release_blocker(&before, name) {
                    bail!("{why}; receipt retained");
                }
            }
            Step::Unload => ensure!(
                self.owns_key && before.key && before.mounted.is_empty(),
                "a mount still holds the key; it was left available"
            ),
        }
        self.pending = Some(step.clone());
        store.save(self)?;
        let ran = storage.apply(&self.tree, &step, &before, key);
        let after = storage
            .observe(&self.tree)
            .context("could not confirm the storage effect; receipt retained")?;
        ensure!(
            after.ids == self.ids,
            "dataset identity changed during the storage call; receipt retained"
        );
        let unchanged = after.key == before.key && after.mounted == before.mounted;
        match ran {
            // Only a reported failure that changed nothing clears the step.
            Ran::Failed(error) if unchanged => {
                self.pending = None;
                store.save(self)?;
                if matches!(step, Step::Unload) {
                    // The census only explains; it runs without the writer lock.
                    storage.unlock();
                    let note = match storage.holders(&self.tree) {
                        Ok(holders) => census::explain(&self.tree.root, &holders),
                        Err(census) => format!(
                            "the key of {} is still loaded. The process census failed, so \
                             what holds it is unknown: {census:#}",
                            self.tree.root
                        ),
                    };
                    bail!("{error:#}\n{note}");
                }
                return Err(error);
            }
            Ran::Failed(error) => {
                return Err(error
                    .context("the storage command failed after state changed; receipt retained"));
            }
            // A late effect or another writer may still change the state:
            // the step stays pending for a later operation to reconcile.
            Ran::Unknown(error) => {
                return Err(error.context(format!(
                    "the outcome of {} is unknown; receipt retained with the step pending",
                    step.verb()
                )));
            }
            Ran::Done if unchanged => bail!(
                "{} reported success, but the storage did not change; another writer may have \
                 acted. Receipt retained with the step pending",
                step.verb()
            ),
            Ran::Done => (),
        }
        let mut expected = before.mounted;
        let mut key_state = before.key;
        match &step {
            Step::Load => key_state = true,
            Step::Unload => key_state = false,
            Step::Mount(name) => {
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
            expected == after.mounted && key_state == after.key,
            "unexpected storage change; receipt retained"
        );
        if let Step::Mount(name) = &step {
            // Confirm the new mount once more before it is recorded as ours.
            let again = storage
                .observe(&self.tree)
                .context("could not confirm the new mount; receipt retained")?;
            ensure!(
                again.mounted.get(name) == after.mounted.get(name) && again.key,
                "the new mount of {name} changed before it was recorded; receipt retained"
            );
        }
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

/// Why `zfs unmount NAME` would release more than this one mount: it also
/// unmounts every mounted descendant dataset, and a mount beneath the path
/// would be left covered or make the unmount fail midway.
fn release_blocker(view: &View, name: &str) -> Option<String> {
    if let Some(other) = view
        .mounted
        .keys()
        .find(|other| *other != name && within(other, name))
    {
        return Some(format!(
            "{other} is mounted beneath {name}; zfs would unmount it too, so both were left mounted"
        ));
    }
    view.nested
        .contains(name)
        .then(|| format!("another mount lies beneath {name}; it was left mounted"))
}

/// Whether `a` lies beneath `b`, by dataset name or by mount path.
fn beneath(ids: &BTreeMap<String, Identity>, a: &str, b: &str) -> bool {
    a != b && (within(a, b) || Path::new(&ids[a].point).starts_with(&ids[b].point))
}

/// An order that releases each mount before any mount it lies beneath, by
/// dataset name or by path; none exists when two mounts each lie beneath
/// the other (a child dataset mounted above its parent's path).
fn release_order(names: &[String], ids: &BTreeMap<String, Identity>) -> Option<Vec<String>> {
    let mut left = names.to_vec();
    let mut order = Vec::with_capacity(left.len());
    while !left.is_empty() {
        let next =
            (0..left.len()).find(|&i| !left.iter().any(|other| beneath(ids, other, &left[i])))?;
        order.push(left.remove(next));
    }
    Some(order)
}

pub enum OpenKey {
    /// A caller's explicit key (stdin or the prompt), if the tree needed one.
    /// It may complete a partly open tree.
    Explicit(Option<KeyBytes>),
    /// The configured pass entry's key, if the tree needed one. It opens only
    /// a closed or a fully open tree.
    Pass(Option<KeyBytes>),
    /// Join a fully open tree; never load a key or mount.
    IfOpen,
}

/// The paths of the named mounts.
fn mount_points<'a>(
    names: impl IntoIterator<Item = &'a String>,
    ids: &'a BTreeMap<String, Identity>,
) -> Vec<&'a Path> {
    names
        .into_iter()
        .filter_map(|name| ids.get(name))
        .map(|id| Path::new(&id.point))
        .collect()
}

/// A pair of paths, one from each list, where one contains the other.
fn crossing<'a>(ours: &[&'a Path], theirs: &[&'a Path]) -> Option<(&'a Path, &'a Path)> {
    ours.iter().find_map(|a| {
        theirs
            .iter()
            .find(|b| a.starts_with(b) || b.starts_with(a))
            .map(|b| (*a, *b))
    })
}

/// Run with the writer lock held: every decision below reads fresh state.
/// `collected_for` names the incarnation a supplied key was collected for
/// (`View::key_target`); a key for another one is never loaded.
pub fn open(
    store: &Store,
    storage: &mut dyn Storage,
    tree: &Tree,
    holder: &str,
    required: bool,
    request: OpenKey,
    collected_for: Option<&str>,
) -> Result<()> {
    let view = storage.observe(tree)?;
    storage.admit(tree, &view)?;
    // Mount parents, by name and by path, before their children; others in
    // their declared order.
    let declared: Vec<String> = tree.mounts.iter().rev().cloned().collect();
    let mut order = release_order(&declared, &view.ids).with_context(|| {
        format!(
            "the declared mounts of {} nest so that no close could release them: a child \
             dataset is mounted above its parent's path. Nothing was opened",
            tree.root
        )
    })?;
    order.reverse();
    let receipt = store.read(tree, &view)?;
    // A mount beneath another label's held member would change what its
    // holder sees and block that close; one above it would cover it.
    let acquiring: Vec<&String> = order
        .iter()
        .filter(|n| !view.mounted.contains_key(*n))
        .collect();
    for other in store.others()? {
        if let Some((ours, theirs)) = crossing(
            &mount_points(acquiring.iter().copied(), &view.ids),
            &mount_points(&other.tree.mounts, &other.ids),
        ) {
            bail!(
                "{} nests with {}, which another label holds; close that hold first",
                ours.display(),
                theirs.display()
            );
        }
    }
    // Each mount this open acquires must be releasable: `zfs unmount` would
    // also take a mounted descendant dataset that this hold did not mount.
    let owned = receipt.as_ref().map(|r| &r.mounts);
    for name in acquiring {
        if let Some(other) = view
            .mounted
            .keys()
            .find(|m| *m != name && within(m, name) && owned.is_none_or(|o| !o.contains_key(*m)))
        {
            bail!(
                "{other} is mounted but {name} above it is not; a close could not release \
                 {name} without unmounting {other}. Close {other} first"
            );
        }
    }
    ensure!(
        !required || (receipt.is_none() && view.closed()),
        "a fresh prompt requires a positively closed dataset and no existing hold"
    );
    let key = match request {
        OpenKey::Explicit(key) => key,
        OpenKey::IfOpen => {
            ensure!(
                view.open(tree) && receipt.as_ref().is_none_or(|r| !r.transitioning()),
                "join requires a fully open dataset with no pending operation"
            );
            None
        }
        OpenKey::Pass(key) => {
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
            key
        }
    };
    if let Some(key) = &key {
        ensure!(
            collected_for.is_none_or(|target| target == view.key_target(tree)),
            "{} changed while its key was collected; nothing was loaded. Repeat the open",
            tree.root
        );
        key.check(&view.key_format)?;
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
            // The key may have been unloaded since it was found loaded.
            ensure!(
                view.key || key.is_some(),
                "{}'s key is not loaded and none was supplied; nothing was opened. Repeat the open",
                tree.root
            );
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
        r.apply(store, storage, Step::Load, key.as_ref())?;
    }
    drop(key);
    for name in order {
        if !view.mounted.contains_key(&name) {
            r.apply(store, storage, Step::Mount(name), None)?;
        }
    }
    let done = storage.observe(tree)?;
    r.verify(&done)?;
    ensure!(
        done.open(tree),
        "dataset did not become completely open, writable where declared; receipt retained"
    );
    r.phase = Phase::Held;
    store.save(&r)
}

/// Run with the writer lock held. A close never consults unit files: it
/// only removes what this custody acquired.
pub fn close(store: &Store, storage: &mut dyn Storage, tree: &Tree, holder: &str) -> Result<()> {
    let view = storage.observe(tree)?;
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
    let acquired: Vec<String> = r.mounts.keys().cloned().collect();
    let order = release_order(&acquired, &r.ids)
        .context("the acquired mounts nest in a cycle; receipt retained")?;
    for name in order {
        r.apply(store, storage, Step::Unmount(name), None)?;
    }
    if r.owns_key {
        r.apply(store, storage, Step::Unload, None)?;
    }
    store.end()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unmount_never_takes_a_mounted_descendant_or_covered_mount() {
        let view = |mounted: &[&str], nested: &[&str]| View {
            ids: BTreeMap::new(),
            key: true,
            key_format: "passphrase".into(),
            mounted: mounted.iter().map(|n| ((*n).to_owned(), 1)).collect(),
            ro: BTreeSet::new(),
            nested: nested.iter().map(|n| (*n).to_owned()).collect(),
        };
        assert!(release_blocker(&view(&["t/v"], &[]), "t/v").is_none());
        assert!(release_blocker(&view(&["t/v", "t/vx"], &[]), "t/v").is_none());
        let child = release_blocker(&view(&["t/v", "t/v/c"], &[]), "t/v").unwrap();
        assert!(child.contains("t/v/c is mounted beneath t/v"), "{child}");
        assert!(release_blocker(&view(&["t/v"], &["t/v"]), "t/v").is_some());
    }

    #[test]
    fn a_layout_with_no_close_order_is_found_before_an_open() {
        let id = |point: &str| -> Identity {
            serde_json::from_value(serde_json::json!({
                "pool": 1, "guid": 2, "created": 3, "object": 4, "point": point, "readonly": false
            }))
            .unwrap()
        };
        let names =
            |list: &[&str]| -> Vec<String> { list.iter().map(|n| (*n).to_owned()).collect() };
        let ids = |pairs: &[(&str, &str)]| -> BTreeMap<String, Identity> {
            pairs
                .iter()
                .map(|(n, p)| ((*n).to_owned(), id(p)))
                .collect()
        };
        // Children by path and by name are released first.
        let nested = ids(&[
            ("t/v", "/srv/v"),
            ("t/v/c", "/srv/v/c"),
            ("t/v/d", "/elsewhere"),
        ]);
        let order = release_order(&names(&["t/v", "t/v/c", "t/v/d"]), &nested).unwrap();
        assert_eq!(order.last().unwrap(), "t/v");
        // The child dataset mounted above its parent's path: no order exists.
        let crossed = ids(&[("t/v", "/srv/v/child"), ("t/v/c", "/srv/v")]);
        assert!(release_order(&names(&["t/v", "t/v/c"]), &crossed).is_none());
    }

    #[test]
    fn another_labels_held_paths_never_nest_with_an_open() {
        let p = |list: &[&'static str]| -> Vec<&'static Path> {
            list.iter().map(|s| Path::new(*s)).collect()
        };
        let held = p(&["/tools", "/srv/data"]);
        assert!(crossing(&p(&["/tools/cache"]), &held).is_some());
        assert!(crossing(&p(&["/"]), &held).is_some());
        assert!(crossing(&p(&["/srv/data"]), &held).is_some());
        assert!(crossing(&p(&["/toolsx", "/srv/other"]), &held).is_none());
    }
}
