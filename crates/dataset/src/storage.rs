//! The root half's storage: observation, the zfs-tools library's identity
//! bound effects under the host's writer lock, the refusal of trees that a
//! unit file also manages, and the census of what still holds a key.

use crate::{
    census,
    config::Tree,
    custody::{Ran, Step, Storage},
    key::KeyBytes,
    observe::{self, Native, View},
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
use zfs_tools::{DatasetTarget, Effect, EffectReply, EffectTarget, GuardCheck, WriterSession};

/// Each library observation around a dispatch.
const OBSERVE: Duration = Duration::from_secs(60);
/// A key load can wait on a slow pool; the other commands are quick.
const LOAD: Duration = Duration::from_secs(180);
const OTHER: Duration = Duration::from_secs(120);
/// Each systemd query.
const QUERY: Duration = Duration::from_secs(30);

pub struct System {
    native: Native,
    session: Option<WriterSession>,
}

impl System {
    pub fn new(native: Native) -> Self {
        Self {
            native,
            session: None,
        }
    }
}

fn library(error: anyhow::Error) -> zfs_tools::Error {
    zfs_tools::Error::new(format!("{error:#}"))
}

impl Storage for System {
    fn observe(&mut self, tree: &Tree) -> Result<View> {
        self.native.observe(tree)
    }

    fn admit(&mut self, tree: &Tree, view: &View) -> Result<()> {
        unmanaged(tree, view)?;
        // Before the open changes anything, every path it will mount on;
        // each mount repeats this for what its parents' mounts revealed.
        for name in tree
            .mounts
            .iter()
            .filter(|n| !view.mounted.contains_key(*n))
        {
            observe::plain_path(&view.ids.get(name).context("unobserved member")?.point)?;
        }
        Ok(())
    }

    fn lock(&mut self, purpose: &str) -> Result<()> {
        if self.session.is_none() {
            self.session = Some(WriterSession::acquire(purpose)?);
        }
        Ok(())
    }

    fn unlock(&mut self) {
        self.session = None;
    }

    fn apply(&mut self, tree: &Tree, step: &Step, before: &View, key: Option<&KeyBytes>) -> Ran {
        match self.dispatch(tree, step, before, key) {
            // Refused before the spawn: nothing ran.
            Err(error) => Ran::Failed(error),
            Ok(EffectReply::Succeeded) => Ran::Done,
            Ok(EffectReply::Failed { status, stderr }) => Ran::Failed(anyhow!(
                "zfs {} exited {status}: {}",
                step.verb(),
                stderr.trim()
            )),
            Ok(EffectReply::Uncertain { why }) => {
                Ran::Unknown(anyhow!("zfs {} has an unknown outcome: {why}", step.verb()))
            }
        }
    }

    fn capture(&mut self, tree: &Tree, view: &View, name: &str) -> Result<BTreeMap<String, u64>> {
        let Self { native, session } = self;
        let session = session.as_mut().context("no writer session")?;
        let targets = view
            .ids
            .iter()
            .map(|(member, id)| DatasetTarget::new(member.as_str(), id.library()))
            .collect::<Result<Vec<_>, _>>()?;
        // The library repeats its admission before the snapshot; this guard
        // repeats dataset's: the same members at the same incarnations, still
        // as declared. Mounts may change meanwhile: a snapshot ignores them.
        let guard = || -> Result<(), zfs_tools::Error> {
            let now = native.observe(tree).map_err(library)?;
            if now.ids != view.ids {
                return Err(zfs_tools::Error::new(format!(
                    "{} changed before its snapshot",
                    tree.root
                )));
            }
            Ok(())
        };
        let readonly = readonly_members(tree, view.ids.keys());
        let mut scope = session.admit_guarded_with_readonly(&targets, &readonly, guard)?;
        let outcome = scope.capture(name)?;
        ensure!(
            outcome.status() == zfs_tools::CaptureStatus::Complete
                && outcome.points().len() == targets.len(),
            "the snapshot {root}@{name} is unfinished; no image was sent. Any @{name} \
             it made stays, since dataset deletes no snapshot: `zfs list -t snapshot -r \
             {root}` names them. {}",
            serde_json::to_string(&outcome)?,
            root = tree.root,
        );
        let mut points = BTreeMap::new();
        for point in outcome.points() {
            let (member, _) = point
                .name
                .split_once('@')
                .context("a captured point without a snapshot name")?;
            ensure!(
                points
                    .insert(member.to_owned(), point.identity.guid.get())
                    .is_none(),
                "the capture reported {member} twice"
            );
        }
        Ok(points)
    }

    fn points(&mut self, tree: &Tree, name: &str) -> Result<BTreeMap<String, u64>> {
        let text = self.native.query(
            self.native.zfs,
            &[
                "list",
                "-H",
                "-p",
                "-r",
                "-t",
                "snapshot",
                "-o",
                "name,guid",
                &tree.root,
            ],
        )?;
        snapshot_points(&text, name)
    }

    fn send(&mut self, snapshot: &str) -> Result<()> {
        ensure!(
            self.session.is_none(),
            "an image is sent without the writer lock"
        );
        let mut command = std::process::Command::new(self.native.zfs);
        command
            .args(["send", "--raw", "-R", snapshot])
            .stdin(std::process::Stdio::null());
        let status = zfs_tools::engine::native::announced(&mut command)
            .status()
            .with_context(|| format!("sending {snapshot}"))?;
        ensure!(status.success(), "zfs send of {snapshot} {status}");
        Ok(())
    }

    fn holders(&mut self, tree: &Tree) -> Result<Vec<String>> {
        let pool = tree.root.split('/').next().unwrap_or(&tree.root);
        let text = self.native.query(
            self.native.zfs,
            &[
                "get",
                "-H",
                "-r",
                "-t",
                "filesystem",
                "-o",
                "name,value",
                "encryptionroot",
                pool,
            ],
        )?;
        census::scan(&users(&text, &tree.root))
    }
}

impl System {
    fn dispatch(
        &mut self,
        tree: &Tree,
        step: &Step,
        before: &View,
        key: Option<&KeyBytes>,
    ) -> Result<EffectReply> {
        let Self { native, session } = self;
        let session = session.as_mut().context("no writer session")?;
        let name = match step {
            Step::Load | Step::Unload => &tree.root,
            Step::Mount(name) | Step::Unmount(name) => name,
        };
        let operand = before.ids.get(name).context("unobserved operand")?;
        let target = DatasetTarget::new(name.as_str(), operand.library())?;
        let effect = match step {
            Step::Load => Effect::load_key_from_input(&target, key.context("missing key")?)?,
            Step::Mount(name) => Effect::mount(&target, tree.readonly_mounts.contains(name)),
            Step::Unmount(_) => Effect::unmount(&target),
            Step::Unload => Effect::unload_key(&target),
        };
        let acquiring = matches!(step, Step::Load | Step::Mount(_));
        // A mountpoint whose components are not plain directories could
        // redirect the mount; checked here, so it never blocks a close.
        let point = matches!(step, Step::Mount(_)).then_some(operand.point.as_str());
        if let Some(point) = point {
            observe::plain_path(point)?;
        }
        // The library repeats its own admission right before the spawn; this
        // guard repeats dataset's, mount IDs and visible paths included, and
        // for an acquisition the unit check: a daemon-reload or a queued job
        // does not take the writer lock.
        let guard = |_: &GuardCheck<'_>| -> Result<(), zfs_tools::Error> {
            let now = native.observe(tree).map_err(library)?;
            if &now != before {
                return Err(zfs_tools::Error::new(format!(
                    "{} changed before its storage call",
                    tree.root
                )));
            }
            if acquiring {
                unmanaged(tree, &now).map_err(library)?;
            }
            if let Some(point) = point {
                observe::plain_path(point).map_err(library)?;
            }
            Ok(())
        };
        let mut scope =
            session.admit_effects_within(&[EffectTarget::dataset(target)], guard, OBSERVE)?;
        let deadline = if matches!(step, Step::Load) {
            LOAD
        } else {
            OTHER
        };
        Ok(scope.dispatch(&effect, deadline)?)
    }
}

/// Each dataset's `@name` snapshot GUID from `zfs list -H -p -o name,guid`.
fn snapshot_points(text: &str, name: &str) -> Result<BTreeMap<String, u64>> {
    let mut points = BTreeMap::new();
    for line in text.lines() {
        let (snapshot, guid) = line
            .split_once('\t')
            .context("unexpected snapshot listing")?;
        let (member, point) = snapshot
            .split_once('@')
            .context("unexpected snapshot listing")?;
        if point == name {
            let guid: u64 = guid.parse().context("unexpected snapshot GUID")?;
            ensure!(
                points.insert(member.to_owned(), guid).is_none(),
                "duplicate snapshot {snapshot}"
            );
        }
    }
    Ok(points)
}

/// Filesystems anywhere in the pool whose encryption root is `root`.
fn users(text: &str, root: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| line.split_once('\t'))
        .filter(|(_, value)| *value == root)
        .map(|(name, _)| name.to_owned())
        .collect()
}

fn run(program: &'static str, args: &[&str]) -> Result<String> {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    Ok(zfs_tools::engine::native::run_within(
        program, &args, QUERY,
    )?)
}

/// The units OpenZFS's generator would make for this tree: the key unit of
/// its root and a mount unit for each declared mountpoint.
fn unit_names(tree: &Tree, view: &View) -> Result<Vec<String>> {
    let escape = |path: bool, value: &str| -> Result<String> {
        let mut args = vec![];
        if path {
            args.push("--path");
        }
        args.extend(["--", value]);
        Ok(run("/usr/bin/systemd-escape", &args)?.trim().to_owned())
    };
    let mut units = vec![format!(
        "zfs-load-key@{}.service",
        escape(false, &tree.root)?
    )];
    for name in &tree.mounts {
        let point = &view.ids.get(name).context("unobserved member")?.point;
        units.push(format!("{}.mount", escape(true, point)?));
    }
    Ok(units)
}

/// Each unit's properties from `systemctl show`, one block per unit.
fn blocks(text: &str) -> Vec<BTreeMap<&str, &str>> {
    text.split("\n\n")
        .filter(|block| !block.trim().is_empty())
        .map(|block| {
            block
                .lines()
                .filter_map(|line| line.split_once('='))
                .collect()
        })
        .collect()
}

/// Refuse a tree that systemd also manages: a mount unit file for a member,
/// which would bind its mount to the key unit, a key unit that is running,
/// or a queued job on any of them.
fn unmanaged(tree: &Tree, view: &View) -> Result<()> {
    let units = unit_names(tree, view)?;
    let mut args = vec![
        "show",
        "--property=Id,LoadState,ActiveState,Job,FragmentPath",
        "--",
    ];
    args.extend(units.iter().map(String::as_str));
    let shown = run("/usr/bin/systemctl", &args)?;
    refuse_managed(&tree.root, &units, &blocks(&shown))
}

fn refuse_managed(root: &str, units: &[String], shown: &[BTreeMap<&str, &str>]) -> Result<()> {
    ensure!(
        shown.len() == units.len(),
        "systemctl described {} of {} units",
        shown.len(),
        units.len()
    );
    for (index, (unit, props)) in units.iter().zip(shown).enumerate() {
        let get = |name: &str| props.get(name).copied().unwrap_or_default();
        ensure!(
            get("Id") == unit,
            "systemctl described {} as {unit}",
            get("Id")
        );
        ensure!(
            get("Job").is_empty(),
            "{unit} has a queued systemd job; open again once it finishes"
        );
        if index == 0 {
            // OpenZFS writes the key unit even under ignore=on; with no mount
            // unit binding to it, nothing starts it.
            let state = get("ActiveState");
            ensure!(
                matches!(state, "inactive" | "failed"),
                "{unit} is {state}: systemd manages the key of {root}. Once nothing uses \
                 {root}, run systemctl stop {unit}, then open it with dataset"
            );
        } else if let Some(fragment) = props
            .get("FragmentPath")
            .filter(|f| !f.is_empty() && get("LoadState") != "masked")
        {
            bail!(
                "{unit} ({fragment}) also manages {root}. Set org.openzfs.systemd:ignore=on on \
                 {root}, let ZED refresh /etc/zfs/zfs-list.cache, and run systemctl daemon-reload"
            );
        }
    }
    Ok(())
}

/// The members read-only by declaration: each declared read-only mount and
/// any member below it, which inherits its `readonly=on`.
fn readonly_members<'a>(tree: &Tree, members: impl Iterator<Item = &'a String>) -> Vec<String> {
    members
        .filter(|member| {
            tree.readonly_mounts.iter().any(|declared| {
                member.as_str() == declared
                    || member
                        .strip_prefix(declared.as_str())
                        .is_some_and(|tail| tail.starts_with('/'))
            })
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn members_below_a_declared_read_only_mount_are_read_only_too() {
        let tree = Tree {
            root: "tank/v".into(),
            mounts: vec!["tank/v/a".into(), "tank/v/tools".into()],
            readonly_mounts: vec!["tank/v/tools".into()],
        };
        let members = [
            "tank/v",
            "tank/v/a",
            "tank/v/tools",
            "tank/v/tools/cache",
            "tank/v/toolsx",
        ]
        .map(String::from);
        assert_eq!(
            readonly_members(&tree, members.iter()),
            ["tank/v/tools", "tank/v/tools/cache"]
        );
    }

    #[test]
    fn snapshot_points_are_read_by_exact_name() {
        let text = "tank/v@image-1\t11\ntank/v@image-10\t12\ntank/v/a@image-1\t13\ntank/w@x\t9\n";
        let points = snapshot_points(text, "image-1").unwrap();
        assert_eq!(
            points.into_iter().collect::<Vec<_>>(),
            [("tank/v".to_owned(), 11), ("tank/v/a".to_owned(), 13)]
        );
        assert!(snapshot_points("tank/v@image-1\t1\ntank/v@image-1\t2\n", "image-1").is_err());
        assert!(snapshot_points("garbage\n", "image-1").is_err());
    }

    #[test]
    fn the_key_users_come_from_the_whole_pool() {
        let text =
            "tank\t-\ntank/v\ttank/v\ntank/v/a\ttank/v\ntank/clone\ttank/v\ntank/vx\ttank/vx\n";
        let found: Vec<_> = users(text, "tank/v").into_iter().collect();
        assert_eq!(found, ["tank/clone", "tank/v", "tank/v/a"]);
    }

    #[test]
    fn mount_unit_files_running_key_units_and_jobs_refuse() {
        let units = vec![
            "zfs-load-key@tank-v.service".to_owned(),
            "v.mount".to_owned(),
        ];
        let key = "Id=zfs-load-key@tank-v.service\nLoadState=loaded\nActiveState=inactive\nJob=\n\
                   FragmentPath=/run/systemd/generator/zfs-load-key@tank-v.service\n";
        let mount = "Id=v.mount\nLoadState=not-found\nActiveState=inactive\nJob=\nFragmentPath=\n";
        let check = |text: String| refuse_managed("tank/v", &units, &blocks(&text));
        // The generated key unit stays under ignore=on; inactive, it passes.
        check(format!("{key}\n{mount}")).unwrap();
        check(format!("{}\n{mount}", key.replace("=inactive", "=failed"))).unwrap();
        let running = check(format!("{}\n{mount}", key.replace("=inactive", "=active")));
        assert!(running.unwrap_err().to_string().contains("systemctl stop"));
        let generated = check(format!(
            "{key}\n{}",
            mount.replace(
                "FragmentPath=",
                "FragmentPath=/run/systemd/generator/v.mount"
            )
        ));
        assert!(
            generated
                .unwrap_err()
                .to_string()
                .contains("org.openzfs.systemd:ignore=on")
        );
        assert!(check(format!("{key}\n{}", mount.replace("Job=", "Job=42"))).is_err());
        assert!(check(format!("{}\n{mount}", key.replace("Job=", "Job=7"))).is_err());
        // A masked mount unit cannot start.
        check(format!(
            "{key}\n{}",
            mount
                .replace("=not-found", "=masked")
                .replace("FragmentPath=", "FragmentPath=/etc/systemd/system/v.mount")
        ))
        .unwrap();
        assert!(check(key.to_owned()).is_err());
        assert!(check(format!("{mount}\n{key}")).is_err());
    }
}
