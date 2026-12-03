use crate::key::KeyBytes;
use crate::{Tree, within};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use zfs_tools::engine::{mountinfo, native::announced};

pub enum Source {
    Prompt { terminal: bool },
    Stdin(KeyBytes),
}

impl Source {
    pub fn check(&self, format: &str, needs_key: bool) -> Result<()> {
        match self {
            Self::Prompt { terminal } => ensure!(
                !needs_key || (*terminal && format != "raw"),
                "--key prompt needs a terminal and a text key for load-key"
            ),
            Self::Stdin(bytes) if format == "raw" => {
                ensure!(bytes.len() == 32, "a raw dataset key must be 32 bytes")
            }
            Self::Stdin(bytes) => {
                let line = bytes.split(|b| *b == b'\n').next().unwrap_or_default();
                ensure!(
                    !line.strip_suffix(b"\r").unwrap_or(line).is_empty(),
                    "empty dataset key"
                );
            }
        }
        Ok(())
    }
}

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
    pub fn same_filesystem(&self, other: &Self) -> bool {
        (self.pool, self.guid, self.created, self.object)
            == (other.pool, other.guid, other.created, other.object)
    }
}

pub struct View {
    pub ids: BTreeMap<String, Identity>,
    pub key: bool,
    pub key_format: String,
    /// The kernel mount ID identifies each particular acquisition.
    pub mounted: BTreeMap<String, u64>,
}

impl View {
    pub fn open(&self, tree: &Tree) -> bool {
        self.key
            && tree
                .mounts
                .iter()
                .all(|name| self.mounted.contains_key(name))
    }
    pub fn closed(&self) -> bool {
        !self.key && self.mounted.is_empty()
    }
}

pub struct Native {
    pub pass: PathBuf,
    pub zfs: PathBuf,
    pub zpool: PathBuf,
    pub sudo: PathBuf,
    pub helper: PathBuf,
    pub mountinfo: PathBuf,
}

impl Native {
    pub fn system() -> Self {
        Self {
            pass: "/usr/bin/pass".into(),
            zfs: "/usr/sbin/zfs".into(),
            zpool: "/usr/sbin/zpool".into(),
            sudo: "/usr/bin/sudo".into(),
            helper: "/usr/bin/secrets-storage".into(),
            mountinfo: "/proc/thread-self/mountinfo".into(),
        }
    }

    fn query(&self, binary: &Path, args: &[&str]) -> Result<String> {
        let mut cmd = Command::new(binary);
        cmd.args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::null());
        let out = announced(&mut cmd).output()?;
        ensure!(
            out.status.success(),
            "storage observation failed: {}",
            binary.display()
        );
        String::from_utf8(out.stdout).context("invalid storage observation")
    }

    pub fn observe(&self, tree: &Tree) -> Result<View> {
        let pool = tree.root.split_once('/').context("missing pool")?.0;
        let pool_args = ["get", "-H", "-p", "-o", "value", "guid", pool];
        let pool_id = self.query(&self.zpool, &pool_args)?;
        let rows = self.query(&self.zfs, &["list", "-H", "-p", "-r", "-t", "filesystem,volume", "-o",
            "name,type,guid,createtxg,objsetid,encryptionroot,keystatus,mounted,mountpoint,canmount,readonly,keyformat", &tree.root])?;
        let mounts = mountinfo::table(&std::fs::read(&self.mountinfo)?)?;
        ensure!(
            self.query(&self.zpool, &pool_args)? == pool_id,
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
                ensure!(
                    !needs_ro || here[0].has_option("ro") || here[0].has_super_option("ro"),
                    "{name} requires a read-only mount; its existing mount was preserved"
                );
                // check-mount independently verifies the visible mount ID, its
                // path components, key and identity twice. It needs no sudo.
                self.query(&self.helper, &["check-mount", name])?;
                mounted.insert(name.into(), here[0].id);
            } else {
                ensure!(
                    aliases.is_empty() && here.is_empty(),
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
        })
    }

    pub fn effect(
        &self,
        verb: &str,
        dataset: &str,
        tree: &Tree,
        before: &View,
        source: Option<&Source>,
    ) -> Result<Option<u64>> {
        let mut cmd = Command::new(&self.sudo);
        cmd.args(["-n", "--"])
            .arg(&self.helper)
            .args(["dataset-effect", verb, dataset, &tree.root])
            .arg(serde_json::to_string(&before.ids[dataset])?)
            .arg(
                before
                    .mounted
                    .get(dataset)
                    .copied()
                    .unwrap_or(0)
                    .to_string(),
            )
            .stdout(Stdio::piped());
        match source {
            None => {
                cmd.stdin(Stdio::null());
            }
            Some(Source::Prompt { terminal }) => {
                ensure!(*terminal, "--key prompt needs a terminal for load-key");
                cmd.stdin(Stdio::inherit());
            }
            Some(Source::Stdin(_)) => {
                cmd.stdin(Stdio::piped());
            }
        }
        let mut child = announced(&mut cmd).spawn()?;
        let written = if let Some(Source::Stdin(bytes)) = source {
            child
                .stdin
                .take()
                .context("missing helper pipe")?
                .write_all(bytes)
        } else {
            Ok(())
        };
        let end = child.wait_with_output()?;
        written.context("writing the selected key to the helper")?;
        ensure!(
            end.status.success(),
            "storage helper failed to {verb} {dataset}"
        );
        let result: BTreeMap<String, Option<u64>> =
            serde_json::from_slice(&end.stdout).context("invalid storage effect receipt")?;
        let id = *result
            .get("mount_id")
            .context("missing mount ID in helper receipt")?;
        ensure!(
            result.len() == 1
                && match verb {
                    "mount" | "mount-readonly" => id.is_some_and(|id| id > 0),
                    _ => id.is_none(),
                },
            "unexpected storage effect receipt"
        );
        Ok(id)
    }
}
