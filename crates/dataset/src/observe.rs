//! Unprivileged observation of one declared tree: identities, key state and
//! the kernel mount that each mounted member holds.

use crate::config::{Tree, within};
use anyhow::{Context, Result, ensure};
use rustix::fs::{AtFlags, Mode, OFlags, StatxFlags};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs,
    io::ErrorKind,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    time::Duration,
};
use zfs_tools::engine::{mountinfo, native::run_within};

/// Each storage query; a stalled one is killed rather than waited on.
const QUERY: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pool: u64,
    guid: u64,
    created: u64,
    object: u64,
    pub point: String,
    readonly: bool,
}

impl Identity {
    /// The ZFS readonly property when observed.
    pub fn readonly(&self) -> bool {
        self.readonly
    }

    pub fn same_filesystem(&self, other: &Self) -> bool {
        (self.pool, self.guid, self.created, self.object)
            == (other.pool, other.guid, other.created, other.object)
    }

    /// The incarnation the zfs-tools library binds an effect to.
    pub fn library(&self) -> zfs_tools::DatasetIdentity {
        zfs_tools::DatasetIdentity {
            pool_guid: zfs_tools::Guid::new(self.pool),
            guid: zfs_tools::Guid::new(self.guid),
            createtxg: zfs_tools::Txg::new(self.created),
            objsetid: zfs_tools::ObjsetId::new(self.object),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub ids: BTreeMap<String, Identity>,
    pub key: bool,
    pub key_format: String,
    /// The boot-unique kernel mount ID of each mounted member, which Linux
    /// never reuses: it identifies one particular acquisition.
    pub mounted: BTreeMap<String, u64>,
    /// Mounted members whose kernel mount is read-only.
    pub ro: BTreeSet<String>,
    /// Mounted members with another mount anywhere beneath their path.
    pub nested: BTreeSet<String>,
}

impl View {
    /// The key is loaded and every declared member is mounted: read-only
    /// where declared so, writable everywhere else.
    pub fn open(&self, tree: &Tree) -> bool {
        self.key
            && tree.mounts.iter().all(|name| {
                self.mounted.contains_key(name)
                    && (tree.readonly_mounts.contains(name)
                        || (!self.ro.contains(name)
                            && self.ids.get(name).is_some_and(|id| !id.readonly)))
            })
    }
    pub fn closed(&self) -> bool {
        !self.key && self.mounted.is_empty()
    }
    /// What a collected key was meant for: the root's incarnation and its
    /// key format, compared again once the key has arrived.
    pub fn key_target(&self, tree: &Tree) -> String {
        match self.ids.get(&tree.root) {
            Some(id) => format!(
                "{}:{}:{}:{}:{}",
                id.pool, id.guid, id.created, id.object, self.key_format
            ),
            None => String::new(),
        }
    }
}

/// Where observation reads. `kernel` adds the checks that resolve real
/// paths: every component of a mounted member's path is a directory, never
/// a symlink, and the mount visible there is the one mountinfo lists. The
/// root half checks an unmounted member's path only before mounting it.
pub struct Native {
    pub zfs: &'static str,
    pub zpool: &'static str,
    pub mountinfo: PathBuf,
    pub kernel: bool,
}

impl Native {
    pub fn system() -> Self {
        Self {
            zfs: "/usr/sbin/zfs",
            zpool: "/usr/sbin/zpool",
            mountinfo: "/proc/thread-self/mountinfo".into(),
            kernel: true,
        }
    }

    /// One bounded read-only query.
    pub fn query(&self, program: &'static str, args: &[&str]) -> Result<String> {
        let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        run_within(program, &args, QUERY).context("storage observation failed")
    }

    pub fn observe(&self, tree: &Tree) -> Result<View> {
        let pool = tree.root.split_once('/').context("missing pool")?.0;
        let pool_args = ["get", "-H", "-p", "-o", "value", "guid", pool];
        let pool_id = self.query(self.zpool, &pool_args)?;
        let rows = self.query(self.zfs, &["list", "-H", "-p", "-r", "-t", "filesystem,volume", "-o",
            "name,type,guid,createtxg,objsetid,encryptionroot,keystatus,mounted,mountpoint,canmount,readonly,keyformat", &tree.root])?;
        if self.kernel {
            // Receipts name mounts by boot-unique ID: refuse before any change.
            visible_mount(Path::new("/"))?;
        }
        let mounts = mountinfo::table(&fs::read(&self.mountinfo)?)?;
        ensure!(
            self.query(self.zpool, &pool_args)? == pool_id,
            "pool changed during observation"
        );
        let number = |s: &str| -> Result<u64> {
            let value: u64 = s.parse()?;
            ensure!(value != 0, "incomplete storage identity");
            Ok(value)
        };
        let pool = number(pool_id.trim())?;
        let declared: BTreeSet<_> = tree.mounts.iter().map(String::as_str).collect();
        let mut ids = BTreeMap::new();
        let mut mounted = BTreeMap::new();
        let mut ro = BTreeSet::new();
        let mut nested = BTreeSet::new();
        let mut keys = BTreeSet::new();
        let mut key_format = None;
        for row in rows.lines() {
            let fields: Vec<_> = row.split('\t').collect();
            let [
                name,
                kind,
                guid,
                txg,
                obj,
                encryptionroot,
                key,
                on,
                point,
                canmount,
                readonly,
                format,
            ] = fields[..]
            else {
                anyhow::bail!("unexpected dataset observation");
            };
            ensure!(
                within(name, &tree.root)
                    && kind == "filesystem"
                    && encryptionroot == tree.root
                    && matches!(key, "available" | "unavailable")
                    && matches!(on, "yes" | "no")
                    && matches!(canmount, "on" | "noauto" | "off")
                    && matches!(readonly, "on" | "off"),
                "invalid member under {}",
                tree.root
            );
            ensure!(
                declared.contains(name) == (point.starts_with('/') && canmount != "off")
                    && (declared.contains(name)
                        || matches!(point, "none" | "-")
                        || canmount == "off"),
                "mountable members of {} differ from the declared mapping at {name}",
                tree.root
            );
            keys.insert(key);
            if name == tree.root {
                ensure!(
                    matches!(format, "raw" | "hex" | "passphrase"),
                    "unknown key format"
                );
                key_format = Some(format.to_owned());
            }
            let needs_ro = tree.readonly_mounts.iter().any(|n| n == name);
            ensure!(
                !needs_ro || readonly == "on",
                "{name} requires the ZFS readonly property on; its existing state was preserved"
            );
            // A writable member with readonly=on, or mounted ro, is observed
            // as such: an open refuses it and a close still releases it.
            let identity = Identity {
                pool,
                guid: number(guid)?,
                created: number(txg)?,
                object: number(obj)?,
                point: point.into(),
                readonly: readonly == "on",
            };
            ensure!(
                ids.insert(name.to_owned(), identity).is_none(),
                "duplicate dataset observation"
            );

            let aliases: Vec<_> = mounts
                .iter()
                .filter(|m| m.filesystem == "zfs" && m.source == OsStr::new(name))
                .collect();
            let here: Vec<_> = mounts
                .iter()
                .filter(|m| m.mount_point == Path::new(point))
                .collect();
            if declared.contains(name) && (needs_ro || on == "no") {
                let point = Path::new(point);
                ensure!(
                    !mounts
                        .iter()
                        .any(|m| m.mount_point != point && m.mount_point.starts_with(point)),
                    "a subordinate filesystem covers part of {name}; its mounts were preserved"
                );
            }
            if on == "yes" {
                ensure!(
                    key == "available"
                        && declared.contains(name)
                        && aliases.len() == 1
                        && here.len() == 1
                        && aliases[0].id == here[0].id
                        && here[0].root == Path::new("/"),
                    "mounted member {name} has a different or covered mount"
                );
                let read_only = here[0].has_option("ro") || here[0].has_super_option("ro");
                ensure!(
                    !needs_ro || read_only,
                    "{name} requires a read-only mount; its existing mount was preserved"
                );
                if read_only {
                    ro.insert(name.to_owned());
                }
                if self.kernel {
                    plain_path(point)?;
                }
                let path = Path::new(point);
                if mounts
                    .iter()
                    .any(|m| m.mount_point != path && m.mount_point.starts_with(path))
                {
                    nested.insert(name.to_owned());
                }
                let id = if self.kernel {
                    let (listed, unique) = visible_mount(path)?;
                    ensure!(
                        listed == here[0].id,
                        "the mount visible at {point} is not the one listed for {name}"
                    );
                    unique
                } else {
                    here[0].id
                };
                mounted.insert(name.into(), id);
            } else {
                // An unmountable member may share a path with a mounted one.
                ensure!(
                    aliases.is_empty() && (here.is_empty() || !declared.contains(name)),
                    "unexpected mount at {name}"
                );
            }
        }
        ensure!(
            ids.contains_key(&tree.root)
                && declared.iter().all(|n| ids.contains_key(*n))
                && keys.len() == 1,
            "incomplete or changing dataset tree"
        );
        for name in &tree.readonly_mounts {
            let point = Path::new(&ids[name].point);
            ensure!(
                !tree
                    .mounts
                    .iter()
                    .any(|other| other != name && Path::new(&ids[other].point).starts_with(point)),
                "declared mount beneath read-only member {name}"
            );
        }
        Ok(View {
            ids,
            key: keys.contains("available"),
            key_format: key_format.context("missing encryption root")?,
            mounted,
            ro,
            nested,
        })
    }
}

/// An absolute, normalized, non-root mountpoint whose existing components
/// are directories and never symlinks, so a mount cannot be redirected.
pub fn plain_path(point: &str) -> Result<()> {
    ensure!(
        point.starts_with('/')
            && point != "/"
            && point
                .split('/')
                .skip(1)
                .all(|s| !s.is_empty() && !matches!(s, "." | "..")),
        "{point} is not an absolute normalized mountpoint"
    );
    let mut current = PathBuf::from("/");
    for part in point.split('/').skip(1) {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(m) => ensure!(
                m.is_dir(),
                "mountpoint component {} is not a directory",
                current.display()
            ),
            Err(e) if e.kind() == ErrorKind::NotFound => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// `STATX_MNT_ID_UNIQUE` (Linux 6.8).
const UNIQUE: u32 = 0x4000;

/// The mount that a path resolves to, through one descriptor opened without
/// following a final symlink: its mountinfo ID, which Linux reuses, and its
/// boot-unique ID, which it never does.
pub fn visible_mount(path: &Path) -> Result<(u64, u64)> {
    let fd = rustix::fs::open(
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let text = fs::read_to_string(format!("/proc/thread-self/fdinfo/{}", fd.as_raw_fd()))?;
    let ids: Vec<_> = text
        .lines()
        .filter_map(|l| l.strip_prefix("mnt_id:"))
        .collect();
    ensure!(ids.len() == 1, "missing visible mount identity");
    let stat = rustix::fs::statx(
        &fd,
        "",
        AtFlags::EMPTY_PATH,
        StatxFlags::from_bits_retain(UNIQUE),
    )?;
    ensure!(
        stat.stx_mask & UNIQUE != 0 && stat.stx_mnt_id != 0,
        "this kernel reports no unique mount ID"
    );
    Ok((ids[0].trim().parse()?, stat.stx_mnt_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mountpoints_refuse_symlinks_and_odd_forms() {
        let dir = std::env::temp_dir().join(format!("dataset-path-{}", std::process::id()));
        fs::create_dir_all(dir.join("real")).unwrap();
        let link = dir.join("link");
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(dir.join("real"), &link).unwrap();
        let text = |p: &Path| p.to_str().unwrap().to_owned();
        assert!(plain_path(&text(&dir.join("real/missing/deeper"))).is_ok());
        assert!(plain_path(&text(&link.join("x"))).is_err());
        for odd in ["/", "relative", "/a//b", "/a/./b", "/a/../b", "/a/"] {
            assert!(plain_path(odd).is_err(), "{odd}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_visible_mount_of_root_is_listed() {
        let table = mountinfo::current().unwrap();
        let root = table
            .iter()
            .rev()
            .find(|m| m.mount_point == Path::new("/"))
            .unwrap();
        let (listed, unique) = visible_mount(Path::new("/")).unwrap();
        assert_eq!(listed, root.id);
        assert!(unique > 0);
    }
}
