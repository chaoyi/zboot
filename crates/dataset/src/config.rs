//! The root-owned registry Fleet renders: which encrypted trees exist, who
//! owns their holds, and which pass entry opens an ordinary one.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::fs::MetadataExt,
    path::Path,
};

pub const REGISTRY: &str = "/etc/zfs-tools/datasets.json";

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tree {
    pub root: String,
    pub mounts: Vec<String>,
    #[serde(default)]
    pub readonly_mounts: Vec<String>,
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
pub struct Dataset {
    pub tree: Tree,
    pub password: Option<String>,
    pub login: bool,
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
pub struct Config {
    pub version: u32,
    pub owner_uid: u32,
    pub datasets: BTreeMap<String, Dataset>,
}

pub fn label(value: &str) -> Result<()> {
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

/// A holder is a label, optionally qualified by one instance label.
pub fn holder(value: &str) -> Result<()> {
    match value.split_once('@') {
        Some((name, instance)) => {
            label(name)?;
            label(instance)
        }
        None => label(value),
    }
}

pub fn within(name: &str, root: &str) -> bool {
    name == root
        || name
            .strip_prefix(root)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

impl Config {
    /// Read the registry, which `trusted_uid` must own and only it may
    /// change, and require `caller_uid` to be its declared owner.
    pub fn read(path: &Path, trusted_uid: u32, caller_uid: u32) -> Result<Self> {
        let parent = path.parent().context("missing mapping directory")?;
        let directory = std::fs::symlink_metadata(parent)?;
        ensure!(
            directory.is_dir() && directory.uid() == trusted_uid && directory.mode() & 0o022 == 0,
            "dataset mapping directory is not protected"
        );
        let file = crate::custody::open_file(path, false)?;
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

    pub fn entry(&self, name: &str) -> Result<(&str, &Dataset)> {
        let (label, entry) = self
            .datasets
            .get_key_value(name)
            .context("unknown dataset label")?;
        Ok((label.as_str(), entry))
    }
}
