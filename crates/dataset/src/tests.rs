use super::*;
use dataset::{
    custody::{OpenKey, Ran, Step, Storage},
    observe::View,
    root::Input,
};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    sync::atomic::{AtomicU32, Ordering},
};

const FAKE: &str = r#"#!/usr/bin/python3 -I
import json, os, sys
from pathlib import Path
home = Path(__file__).parent
tool = Path(__file__).name
args = sys.argv[1:]
state = json.loads((home/"storage").read_text())
root = "tank/data" if (home/"use-data").exists() else "tank/vault"
members = [root, root+"/a", root+"/tools"]
bump = 1000 if (home/"recreated").exists() else 0
def ro(i): return bool((i==2 and state["readonly"]) or (i==1 and (home/"a-readonly").exists()))
def save():
    (home/"storage").write_text(json.dumps(state))
    with (home/"mountinfo").open("w") as f:
        for n, m in state["mounts"].items():
            assert n in members[1:]
            point=home/n.rsplit("/",1)[1]
            opts="ro" if n.endswith("/tools") and state["readonly"] else "rw"
            print(f"{m} 1 0:20 / {point} {opts} - zfs {n} {opts}", file=f)
if tool == "zpool":
    assert args == ["get","-H","-p","-o","value","guid","tank"]
    print(60)
elif tool == "zfs":
    assert args == ["list","-H","-p","-r","-t","filesystem,volume","-o",
        "name,type,guid,createtxg,objsetid,encryptionroot,keystatus,mounted,mountpoint,canmount,readonly,keyformat",root]
    if (home/"unreadable").exists(): sys.exit(1)
    for i, name in enumerate(members):
        point = "none" if i == 0 else str(home/name.rsplit("/",1)[1])
        print(name,"filesystem",i+41+bump,7,i+89,root,"available" if state["key"] else "unavailable",
            "yes" if name in state["mounts"] else "no",point,"on",
            "on" if ro(i) else "off","passphrase",sep="\t")
elif tool == "effect":
    verb,name,expected_root,raw,expected_mount = args
    assert expected_root==root
    i=members.index(name)
    point = "none" if i == 0 else str(home/name.rsplit("/",1)[1])
    assert json.loads(raw)=={"pool":60,"guid":i+41+bump,"created":7,"object":i+89,"point":point,"readonly":ro(i)}
    if (home/"race-key").exists() and verb == "load":
        state["key"]=True
        save()
    if (home/"replace-mount").exists() and verb=="unmount":
        state["mounts"][name]+=500
        save()
    if int(expected_mount)!=state["mounts"].get(name,0): sys.exit(1)
    with (home/"actions").open("a") as f: print(verb,name,file=f)
    if (home/"refuse").exists() and (home/"refuse").read_text() == verb+" "+name:
        print(f"cannot {verb} {name}: refused by the fixture", file=sys.stderr)
        sys.exit(1)
    if (home/"noop").exists() and (home/"noop").read_text() == verb+" "+name:
        sys.exit(0)
    if verb == "load":
        if state["key"]: sys.exit(1)
        assert name==root
        assert sys.stdin.buffer.read() == b"throwaway\n"
        state["key"] = True
    elif verb in ("mount","mount-readonly"):
        assert state["key"] and name not in state["mounts"]
        assert (verb == "mount-readonly") == (name.endswith("/tools") and state["readonly"])
        state["mounts"][name] = state["next"]
        state["next"] += 1
    elif verb == "unmount":
        del state["mounts"][name]
    elif verb == "unload-key":
        assert not state["mounts"]
        state["key"] = False
    else: raise ValueError(verb)
    save()
    if (home/"changed-then-failed").exists(): sys.exit(1)
else: raise ValueError(tool)
"#;

/// The root half's storage over the fixture scripts.
struct Fake {
    dir: PathBuf,
    native: Native,
    locked: bool,
}

impl Fake {
    fn new(dir: &Path) -> Self {
        Self {
            dir: dir.into(),
            native: Fixture::native(dir),
            locked: false,
        }
    }
}

impl Storage for Fake {
    fn observe(&mut self, tree: &Tree) -> Result<View> {
        self.native.observe(tree)
    }
    fn admit(&mut self, tree: &Tree, _: &View) -> Result<()> {
        ensure!(
            !self.dir.join("units").exists(),
            "a unit file also manages {}",
            tree.root
        );
        Ok(())
    }
    fn lock(&mut self, _: &str) -> Result<()> {
        self.locked = true;
        Ok(())
    }
    fn apply(&mut self, tree: &Tree, step: &Step, before: &View, key: Option<&KeyBytes>) -> Ran {
        match self.effect(tree, step, before, key) {
            Err(error) => Ran::Failed(error),
            Ok(()) if self.dir.join("uncertain").exists() => {
                Ran::Unknown(anyhow::anyhow!("the fixture lost track of the command"))
            }
            Ok(()) => Ran::Done,
        }
    }
    fn unlock(&mut self) {
        self.locked = false;
    }
    fn capture(&mut self, tree: &Tree, view: &View, name: &str) -> Result<BTreeMap<String, u64>> {
        assert!(self.locked, "a snapshot without the writer lock");
        ensure!(
            !self.dir.join("capture-fails").exists(),
            "the fixture refused the snapshot"
        );
        assert!(
            tree.readonly_mounts.iter().all(|m| view.ids[m].readonly()),
            "a declared read-only member was captured without readonly=on"
        );
        let points: BTreeMap<_, _> = view
            .ids
            .keys()
            .enumerate()
            .map(|(i, member)| (member.clone(), 500 + i as u64))
            .collect();
        fs::write(
            self.dir.join("snapshots"),
            serde_json::to_string(&(name, &points))?,
        )?;
        Ok(points)
    }
    fn points(&mut self, _: &Tree, name: &str) -> Result<BTreeMap<String, u64>> {
        let (taken, mut points): (String, BTreeMap<String, u64>) =
            serde_json::from_slice(&fs::read(self.dir.join("snapshots"))?)?;
        assert_eq!(taken, name);
        if self.dir.join("resnap").exists() {
            *points.values_mut().next().unwrap() += 1;
        }
        // A member destroyed and made again has lost its snapshot with it.
        if self.dir.join("recreated").exists() {
            points.pop_last();
        }
        Ok(points)
    }
    fn send(&mut self, snapshot: &str) -> Result<()> {
        assert!(!self.locked, "an image was sent under the writer lock");
        ensure!(
            !self.dir.join("send-fails").exists(),
            "zfs send of {snapshot} exit status: 1"
        );
        let mut log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("sent"))?;
        writeln!(log, "{snapshot}")?;
        if self.dir.join("replace-during-send").exists() {
            fs::write(self.dir.join("recreated"), "")?;
        }
        // The operator opens the tree partway meanwhile: its mounts are no
        // longer whole, which an observation would refuse.
        if self.dir.join("open-during-send").exists() {
            let mut state: serde_json::Value =
                serde_json::from_slice(&fs::read(self.dir.join("storage"))?)?;
            state["key"] = true.into();
            state["mounts"] = serde_json::json!({ "tank/vault": 999 });
            fs::write(self.dir.join("storage"), state.to_string())?;
        }
        Ok(())
    }
    fn holders(&mut self, _: &Tree) -> Result<Vec<String>> {
        assert!(!self.locked, "the census ran under the writer lock");
        ensure!(
            !self.dir.join("census-fails").exists(),
            "the fixture's /proc is unreadable"
        );
        Ok(fs::read_to_string(self.dir.join("holders"))
            .map(|text| text.lines().map(str::to_owned).collect())
            .unwrap_or_default())
    }
}

impl Fake {
    fn effect(
        &mut self,
        tree: &Tree,
        step: &Step,
        before: &View,
        key: Option<&KeyBytes>,
    ) -> Result<()> {
        assert!(self.locked, "a storage call without the writer lock");
        let (verb, name) = match step {
            Step::Load => ("load", &tree.root),
            Step::Mount(name) if tree.readonly_mounts.contains(name) => ("mount-readonly", name),
            Step::Mount(name) => ("mount", name),
            Step::Unmount(name) => ("unmount", name),
            Step::Unload => ("unload-key", &tree.root),
        };
        let mut cmd = Command::new(self.dir.join("effect"));
        cmd.args([verb, name, &tree.root])
            .arg(serde_json::to_string(&before.ids[name])?)
            .arg(before.mounted.get(name).copied().unwrap_or(0).to_string())
            .stdin(if key.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = zfs_tools::engine::native::announced(&mut cmd).spawn()?;
        if let Some(key) = key {
            child.stdin.take().unwrap().write_all(key)?;
        }
        let out = child.wait_with_output()?;
        ensure!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
        Ok(())
    }
}

/// The root half, run in this process with fixture storage and input.
struct InProcess<'a> {
    fixture: &'a Fixture,
}

impl Privileged for InProcess<'_> {
    fn run(&mut self, args: &[String], key: Option<&KeyBytes>) -> Result<()> {
        let request = root::Request::try_parse_from(
            std::iter::once("dataset-root").chain(args.iter().map(String::as_str)),
        )?;
        let f = self.fixture;
        let supplied = key.map(|k| k.to_vec());
        root::execute(
            request.action,
            &f.config,
            &f.store(),
            f.uid,
            rustix::process::getgid().as_raw(),
            &mut Fake::new(&f.dir),
            Input {
                prompt: &|root| {
                    ensure!(
                        f.dir.join("terminal").exists(),
                        "--key prompt needs a terminal and a text key for load-key"
                    );
                    let mut log = fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(f.dir.join("prompts"))?;
                    writeln!(log, "{root}")?;
                    // A key is collected before any lock is taken.
                    let gid = rustix::process::getgid().as_raw();
                    drop(custody::Store::lock(&f.store(), f.uid, gid, "probe")?);
                    KeyBytes::read(b"throwaway\n".as_slice())
                },
                stdin: &|| {
                    let gid = rustix::process::getgid().as_raw();
                    drop(custody::Store::lock(&f.store(), f.uid, gid, "probe")?);
                    KeyBytes::read(supplied.as_deref().context("no key on stdin")?)
                },
                terminal_output: f.dir.join("root-terminal").exists(),
            },
        )
    }
}

static NEXT: AtomicU32 = AtomicU32::new(0);
// One fixture at a time. A child another test thread spawns holds copies of
// every descriptor until it execs, the fixture's lock file among them, and
// the flock lives on in that copy after the test closes its own; its next
// open then meets "another dataset operation is running". Under host load
// that window is long enough to fail most runs.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
struct Fixture {
    dir: PathBuf,
    config: Config,
    uid: u32,
    _serial: std::sync::MutexGuard<'static, ()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).unwrap();
    }
}
impl Fixture {
    fn native(dir: &Path) -> Native {
        // The library's bounded queries name their program statically.
        let program = |name: &str| -> &'static str {
            Box::leak(dir.join(name).to_str().unwrap().to_owned().into_boxed_str())
        };
        Native {
            zfs: program("zfs"),
            zpool: program("zpool"),
            mountinfo: dir.join("mountinfo"),
            kernel: false,
        }
    }

    fn store(&self) -> PathBuf {
        self.dir.join("dataset")
    }

    fn new() -> Self {
        use std::os::unix::fs::DirBuilderExt;
        let serial = SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let uid = rustix::process::getuid().as_raw();
        let dir = std::env::temp_dir().join(format!(
            "dataset-fixture-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        for tool in ["zfs", "zpool", "effect"] {
            let path = dir.join(tool);
            fs::write(&path, FAKE).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        for child in ["a", "tools"] {
            fs::create_dir(dir.join(child)).unwrap();
        }
        fs::write(dir.join("mountinfo"), "").unwrap();
        fs::write(dir.join("actions"), "").unwrap();
        fs::write(
            dir.join("storage"),
            r#"{"key":false,"mounts":{},"next":21,"readonly":true}"#,
        )
        .unwrap();
        let path = dir.join("datasets.json");
        fs::write(&path,serde_json::json!({"version":1,"owner_uid":uid,"datasets":{"vault":{
            "root":"tank/vault","mounts":["tank/vault/a","tank/vault/tools"],"readonly_mounts":["tank/vault/tools"]
        }}}).to_string()).unwrap();
        // The mapping must not be group-writable whatever the umask.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let config = Config::read(&path, uid, uid).unwrap();
        Self {
            dir,
            config,
            uid,
            _serial: serial,
        }
    }
    fn run(&self, args: &[&str], require_closed: bool) -> Result<u8> {
        let cli = Cli::try_parse_from(std::iter::once("dataset").chain(args.iter().copied()))?;
        let native = Self::native(&self.dir);
        let pass = self.dir.join("pass");
        let store = self.store();
        Front {
            cfg: &self.config,
            native: &native,
            pass: &pass,
            store_dir: &store,
            store_owner: self.uid,
            privileged: &mut InProcess { fixture: self },
            terminal: false,
            terminal_output: self.dir.join("front-terminal").exists(),
            stdin: &|| {
                // A root replaced while the caller's key was being read.
                if self.dir.join("recreate-on-read").exists() {
                    fs::write(self.dir.join("recreated"), "")?;
                }
                KeyBytes::read(b"throwaway\n".as_slice())
            },
        }
        .execute(cli.action, require_closed)
    }
    fn open(&self, holder: &str) -> Result<u8> {
        self.run(&["open", "--key", "stdin", "--as", holder, "vault"], false)
    }
    fn close(&self, holder: &str) -> Result<u8> {
        self.run(&["close", "--as", holder, "vault"], false)
    }
    fn status(&self) -> Result<u8> {
        self.run(&["status", "vault"], false)
    }
    fn actions(&self) -> String {
        fs::read_to_string(self.dir.join("actions")).unwrap()
    }
    fn current(&self) -> serde_json::Value {
        serde_json::from_slice(&fs::read(self.dir.join("storage")).unwrap()).unwrap()
    }
    fn change(&self, name: &str, field: serde_json::Value) {
        let mut v = self.current();
        v[name] = field;
        fs::write(self.dir.join("storage"), v.to_string()).unwrap();
    }
    /// The root half's storage and exclusive store, for direct custody calls.
    fn custody(&self) -> (custody::Store, Fake) {
        let mut fake = Fake::new(&self.dir);
        fake.locked = true;
        (
            custody::Store::lock(
                &self.store(),
                self.uid,
                rustix::process::getgid().as_raw(),
                "vault",
            )
            .unwrap(),
            fake,
        )
    }
}

fn throwaway() -> KeyBytes {
    KeyBytes::read(b"throwaway\n".as_slice()).unwrap()
}

#[test]
fn named_holds_are_idempotent_and_only_the_last_one_releases() {
    let f = Fixture::new();
    assert_eq!(f.status().unwrap(), 1);
    f.open("safe").unwrap();
    assert_eq!(f.status().unwrap(), 0);
    f.open("safe").unwrap();
    f.open("copy").unwrap();
    let opens = f.actions();
    assert_eq!(opens.lines().count(), 3);
    assert!(opens.contains("mount-readonly tank/vault/tools"));
    f.close("unknown").unwrap();
    f.close("safe").unwrap();
    f.close("safe").unwrap();
    assert_eq!(f.actions(), opens);
    assert_eq!(f.status().unwrap(), 0);
    f.close("copy").unwrap();
    assert_eq!(f.status().unwrap(), 1);
    assert_eq!(f.actions().lines().count(), 6);
    assert_eq!(f.current()["key"], false);
}

#[test]
fn an_unmanaged_open_tree_is_never_closed_by_dataset() {
    let f = Fixture::new();
    f.open("legacy-fixture").unwrap();
    // Simulate a tree the pre-existing manager brought up, without a
    // dataset receipt. The kernel view and physical storage stay as seen.
    fs::remove_file(f.dir.join("dataset/vault.json")).unwrap();
    let before = f.current();
    let actions = f.actions();
    assert!(
        f.run(&["open", "--as", "safe", "--key", "prompt", "vault"], true)
            .is_err()
    );
    f.open("safe").unwrap();
    f.close("safe").unwrap();
    assert_eq!(f.current(), before);
    assert_eq!(f.actions(), actions);
    assert_eq!(f.status().unwrap(), 0);
}

#[test]
fn a_partly_preopened_vault_keeps_its_original_mount_and_key() {
    let f = Fixture::new();
    f.change("key", true.into());
    f.change("mounts", serde_json::json!({"tank/vault/a":15}));
    fs::write(
        f.dir.join("mountinfo"),
        format!(
            "15 1 0:20 / {}/a rw - zfs tank/vault/a rw\n",
            f.dir.display()
        ),
    )
    .unwrap();
    let before = f.current()["mounts"].clone();
    assert!(f.status().is_err());
    f.open("safe").unwrap();
    f.close("safe").unwrap();
    assert_eq!(f.current()["mounts"], before);
    assert_eq!(f.current()["key"], true);
    assert_eq!(
        f.actions(),
        "mount-readonly tank/vault/tools\nunmount tank/vault/tools\n"
    );
}

#[test]
fn failed_open_and_busy_last_close_keep_the_owner_and_completed_effects() {
    let f = Fixture::new();
    fs::write(f.dir.join("refuse"), "mount-readonly tank/vault/tools").unwrap();
    assert!(f.open("safe").is_err());
    assert!(f.status().is_err());
    assert!(f.open("other").is_err());
    assert!(f.current()["mounts"]["tank/vault/a"].is_number());
    fs::remove_file(f.dir.join("refuse")).unwrap();
    f.open("safe").unwrap();
    fs::write(f.dir.join("refuse"), "unmount tank/vault/a").unwrap();
    assert!(f.close("safe").is_err());
    f.close("other").unwrap();
    assert!(f.dir.join("dataset/vault.json").exists());
    fs::remove_file(f.dir.join("refuse")).unwrap();
    f.close("safe").unwrap();
    assert_eq!(f.status().unwrap(), 1);
}

#[test]
fn a_changed_but_unconfirmed_acquisition_is_preserved() {
    let f = Fixture::new();
    fs::write(f.dir.join("changed-then-failed"), "").unwrap();
    assert!(f.open("safe").is_err());
    assert_eq!(f.current()["key"], true);
    assert!(f.status().is_err());
    fs::remove_file(f.dir.join("changed-then-failed")).unwrap();
    f.close("safe").unwrap();
    assert_eq!(f.current()["key"], true);
    assert!(!f.actions().contains("unload-key"));
    assert!(f.status().is_err()); // key loaded, declared mounts absent
}

#[test]
fn absent_authority_wrong_key_source_and_unknown_state_cannot_be_closed() {
    let f = Fixture::new();
    assert!(
        f.run(&["open", "--as", "safe", "--key", "prompt", "vault"], true)
            .is_err()
    );
    assert!(
        f.run(&["open", "--as", "safe", "--key", "stdin", "vault"], true)
            .is_err()
    );
    assert!(f.run(&["open", "--as", "safe", "vault"], false).is_err());
    assert!(f.run(&["status", "other"], false).is_err());
    f.change("readonly", false.into());
    assert!(f.open("safe").unwrap_err().to_string().contains("readonly"));
    assert_eq!(f.actions(), "");
    f.change("readonly", true.into());
    fs::write(f.dir.join("unreadable"), "").unwrap();
    assert!(f.status().is_err());
    assert_eq!(f.actions(), "");
    assert_ne!(
        hold_name("safe", Some("safe-a.service")).unwrap(),
        hold_name("safe", Some("safe-b.service")).unwrap()
    );
    assert_ne!(
        hold_name("safe", Some("safe-a.service")).unwrap(),
        hold_name("safe", None).unwrap()
    );
}

#[test]
fn renaming_an_active_label_cannot_create_a_second_receipt() {
    let mut f = Fixture::new();
    f.open("one").unwrap();
    let tree = f.config.datasets.remove("vault").unwrap();
    f.config.datasets.insert("renamed".into(), tree);
    let e = f
        .run(&["open", "--key", "stdin", "--as", "two", "renamed"], false)
        .unwrap_err();
    assert!(e.to_string().contains("different label"), "{e:#}");
    assert!(!f.dir.join("dataset/renamed.json").exists());
}

#[test]
fn a_submount_over_already_open_readonly_tools_is_refused() {
    let f = Fixture::new();
    f.open("first").unwrap();
    let path = f.dir.join("mountinfo");
    let mut table = fs::read_to_string(&path).unwrap();
    table.push_str(&format!(
        "999 21 0:9 / {}/tools/overlay rw - tmpfs other rw\n",
        f.dir.display()
    ));
    fs::write(path, table).unwrap();
    let before = f.actions();
    assert!(f.status().is_err());
    assert!(f.open("second").is_err());
    assert!(f.close("first").is_err());
    assert_eq!(f.actions(), before);
}

#[test]
fn replacing_a_mount_at_helper_intake_preserves_the_new_mount() {
    let f = Fixture::new();
    f.open("safe").unwrap();
    fs::write(f.dir.join("replace-mount"), "").unwrap();
    assert!(f.close("safe").is_err());
    assert_eq!(f.current()["mounts"].as_object().unwrap().len(), 2);
    assert!(
        f.current()["mounts"]
            .as_object()
            .unwrap()
            .values()
            .any(|v| v.as_u64().unwrap() > 500)
    );
    assert!(f.dir.join("dataset/vault.json").exists());
    assert!(!f.actions().contains("unload-key"));
}

#[test]
fn empty_and_oversized_piped_keys_are_refused_without_prompting() {
    for bytes in [b"".as_slice(), &[0; 4097]] {
        assert!(KeyBytes::read(bytes).is_err());
    }
    for bytes in [b"\n".as_slice(), b"\r\n", b"\nsecond line"] {
        assert!(KeyBytes::read(bytes).unwrap().check("passphrase").is_err());
    }
    assert!(
        KeyBytes::read(&[b'\n'; 32][..])
            .unwrap()
            .check("raw")
            .is_ok()
    );
    assert!(
        KeyBytes::read(&[b'x'; 31][..])
            .unwrap()
            .check("raw")
            .is_err()
    );
    assert!(throwaway().check("passphrase").is_ok());
}

#[test]
fn holds_from_separate_safe_runtimes_and_untagged_manual_calls_are_distinct() {
    let f = Fixture::new();
    let (store, mut fake) = f.custody();
    let tree = &f.config.datasets["vault"].tree;
    let a = hold_name("safe", Some("safe-a.service")).unwrap();
    let b = hold_name("safe", Some("safe-b.service")).unwrap();
    for owner in [&a, &b] {
        custody::open(
            &store,
            &mut fake,
            tree,
            owner,
            false,
            OpenKey::Explicit(Some(throwaway())),
            None,
        )
        .unwrap();
    }
    custody::close(&store, &mut fake, tree, "safe").unwrap();
    custody::close(&store, &mut fake, tree, &a).unwrap();
    assert_eq!(f.actions().lines().count(), 3);
    custody::close(&store, &mut fake, tree, &b).unwrap();
    assert_eq!(f.current()["key"], false);
}

#[test]
fn an_external_opener_cannot_supply_a_fresh_recovery_prompt() {
    let f = Fixture::new();
    let (store, mut fake) = f.custody();
    let tree = &f.config.datasets["vault"].tree;
    fs::write(f.dir.join("race-key"), "").unwrap();
    let fresh = |fake: &mut Fake| {
        custody::open(
            &store,
            fake,
            tree,
            "safe",
            true,
            OpenKey::Explicit(Some(throwaway())),
            None,
        )
    };
    assert!(fresh(&mut fake).is_err());
    assert_eq!(f.current()["key"], true);
    assert!(fresh(&mut fake).is_err());
    custody::close(&store, &mut fake, tree, "safe").unwrap();
    assert_eq!(f.current()["key"], true);
    assert!(!f.actions().contains("unload-key"));
}

#[test]
fn the_root_half_asks_once_and_only_when_the_key_is_needed() {
    let f = Fixture::new();
    let prompt = ["open", "--key", "prompt", "--as", "safe", "vault"];
    // No terminal: the root half refuses before asking or changing anything.
    assert!(f.run(&prompt, true).is_err());
    assert!(!f.dir.join("prompts").exists());
    assert_eq!(f.actions(), "");
    fs::write(f.dir.join("terminal"), "").unwrap();
    f.run(&prompt, true).unwrap();
    assert!(f.actions().starts_with("load tank/vault\n"));
    // A loaded key is never asked for again, even without a terminal.
    fs::remove_file(f.dir.join("terminal")).unwrap();
    f.run(&prompt, false).unwrap();
    assert_eq!(
        fs::read_to_string(f.dir.join("prompts")).unwrap(),
        "tank/vault\n"
    );
    // A fresh open refuses a tree that is already open, without asking.
    assert!(f.run(&prompt, true).is_err());
    f.close("safe").unwrap();
    assert_eq!(f.current()["key"], false);
}

#[test]
fn the_prompt_reads_only_what_systemd_ask_password_prints() {
    let f = Fixture::new();
    let ask = f.dir.join("ask");
    fs::write(
        &ask,
        "#!/bin/sh\n[ \"$1 $2 $3 $4\" = '--timeout=0 --emoji=no --echo=no --id=dataset:tank/vault' ] || exit 9\nprintf 'throwaway\\n'\n",
    )
    .unwrap();
    fs::set_permissions(&ask, fs::Permissions::from_mode(0o700)).unwrap();
    let key = KeyBytes::from_prompt(&ask, "tank/vault").unwrap();
    assert_eq!(&key[..], b"throwaway\n");
    fs::write(&ask, "#!/bin/sh\nexit 1\n").unwrap();
    assert!(KeyBytes::from_prompt(&ask, "tank/vault").is_err());
}

#[test]
fn a_unit_file_refuses_an_open_but_never_a_close() {
    let f = Fixture::new();
    f.open("safe").unwrap();
    let opened = f.actions();
    fs::write(f.dir.join("units"), "").unwrap();
    let error = f.open("other").unwrap_err();
    assert!(format!("{error:#}").contains("unit file"), "{error:#}");
    assert_eq!(f.actions(), opened);
    f.close("safe").unwrap();
    assert_eq!(f.current()["key"], false);
    assert!(f.open("safe").is_err());
    assert_eq!(f.current()["key"], false);
}

#[test]
fn a_busy_unload_names_its_holders_and_the_same_close_finishes_later() {
    let f = Fixture::new();
    f.open("safe").unwrap();
    fs::write(f.dir.join("refuse"), "unload-key tank/vault").unwrap();
    fs::write(
        f.dir.join("holders"),
        "mnt:[4026533139] (private copy) mounts /x; processes: 7 qemu-system-x86 (uid 1000, lab.scope)\n",
    )
    .unwrap();
    let error = format!("{:#}", f.close("safe").unwrap_err());
    assert!(error.contains("refused by the fixture"), "{error}");
    assert!(
        error.contains("still loaded") && error.contains("qemu-system-x86"),
        "{error}"
    );
    assert_eq!(f.current()["key"], true);
    assert!(f.current()["mounts"].as_object().unwrap().is_empty());
    assert!(f.store().join("vault.json").exists());
    // Another holder cannot join a tree that is closing.
    assert!(f.open("other").is_err());
    fs::remove_file(f.dir.join("refuse")).unwrap();
    f.close("safe").unwrap();
    assert_eq!(f.current()["key"], false);
    assert!(!f.store().join("vault.json").exists());
}

#[test]
fn receipts_are_root_owned_in_production_and_readable_for_status() {
    let f = Fixture::new();
    f.open("safe").unwrap();
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&f.store()), 0o755);
    assert_eq!(mode(&f.store().join("vault.json")), 0o644);
    // Only the declared owner's group can take status's shared lock.
    let lock = f.store().join("holds.lock");
    assert_eq!(mode(&lock), 0o640);
    assert_eq!(
        std::os::unix::fs::MetadataExt::gid(&fs::metadata(&lock).unwrap()),
        rustix::process::getgid().as_raw()
    );
    // While an operation runs (before its first receipt exists), status is
    // uncertain, never closed.
    let gid = rustix::process::getgid();
    let held = custody::Store::lock(&f.store(), f.uid, gid.as_raw(), "vault").unwrap();
    let error = f.status().unwrap_err();
    assert!(
        error.to_string().contains("operation is running"),
        "{error:#}"
    );
    assert!(f.open("other").is_err());
    drop(held);
    // A status reader's shared lock only delays an operation.
    let reader = custody::Store::reader(&f.store(), f.uid, "vault").unwrap();
    let late = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(300));
        drop(reader);
    });
    f.close("safe").unwrap();
    late.join().unwrap();
    assert_eq!(f.status().unwrap(), 1);
}

impl Fixture {
    fn data() -> Self {
        let mut f = Self::new();
        fs::write(f.dir.join("use-data"), "").unwrap();
        let mapping = serde_json::json!({
            "version": 1, "owner_uid": f.uid, "datasets": {
                "data": {"root":"tank/data","mounts":["tank/data/a","tank/data/tools"],
                         "readonly_mounts":["tank/data/tools"],"login":true,"password":"zfs/data-key"}
            }
        });
        let path = f.dir.join("datasets.json");
        fs::write(&path, mapping.to_string()).unwrap();
        f.config = Config::read(&path, f.uid, f.uid).unwrap();
        fs::write(
            f.dir.join("pass"),
            r#"#!/usr/bin/python3 -I
import json, sys
from pathlib import Path
home = Path(__file__).parent
assert sys.argv[1:] == ["show", "zfs/data-key"]
with (home/"pass-calls").open("a") as out: print("called", file=out)
mode = (home/"pass-mode").read_text() if (home/"pass-mode").exists() else ""
if mode == "empty": sys.exit(0)
if mode == "large":
    sys.stdout.buffer.write(b"x" * 131072)
    sys.exit(0)
if mode == "race":
    state = json.loads((home/"storage").read_text())
    state["key"] = True
    (home/"storage").write_text(json.dumps(state))
if mode == "recreate":
    (home/"recreated").write_text("")
sys.stdout.buffer.write(b"throwaway\n")
if mode == "failed":
    import os
    (home/"pass-stderr").write_text(os.readlink("/proc/self/fd/2"))
    print("fixture-sensitive-diagnostic", file=sys.stderr)
    sys.exit(3)
"#,
        )
        .unwrap();
        fs::set_permissions(f.dir.join("pass"), fs::Permissions::from_mode(0o700)).unwrap();
        f
    }
    fn holders(&self) -> Vec<String> {
        let store = custody::Store::reader(&self.store(), self.uid, "data").unwrap();
        dataset_status(
            &store,
            &Self::native(&self.dir),
            &self.config.datasets["data"].tree,
        )
        .unwrap()
        .1
    }
}

#[test]
fn named_open_requires_verified_producer_and_complete_state() {
    for failure in ["empty", "large", "failed", "race", "recreate"] {
        let f = Fixture::data();
        fs::write(f.dir.join("pass-mode"), failure).unwrap();
        let error = f.run(&["open", "data"], false).unwrap_err();
        assert!(!format!("{error:#}").contains("throwaway"));
        assert!(!format!("{error:#}").contains("fixture-sensitive"));
        if failure == "failed" {
            // pass's own reason reaches the caller's stderr, not the error.
            let stderr = fs::read_to_string(f.dir.join("pass-stderr")).unwrap();
            assert_eq!(
                stderr,
                fs::read_link("/proc/self/fd/2").unwrap().to_str().unwrap()
            );
            assert!(format!("{error:#}").contains("its own message, if any, is above"));
        }
        if failure == "large" {
            // The refusal is dataset's own, not pass's exit after the kill.
            assert!(!format!("{error:#}").contains("its own message"));
        }
        assert!(f.actions().is_empty());
        assert!(!f.dir.join("dataset/data.json").exists());
    }
    let f = Fixture::data();
    f.change("key", true.into());
    assert!(f.run(&["open", "data"], false).is_err());
    assert!(!f.dir.join("pass-calls").exists());
    assert!(f.actions().is_empty());
}

#[test]
fn pass_data_holds_survive_policy_changes_and_checks_precede_effects() {
    let mut f = Fixture::data();
    let backup = [
        "--as",
        "protect-example",
        "--expect-root",
        "tank/data",
        "data",
    ];
    for args in [
        &["open", "data", "unknown"][..],
        &[
            "open",
            "--if-open",
            "--as",
            "protect-example",
            "--expect-root",
            "tank/data",
            "data",
        ],
        &[
            "open",
            "--as",
            "protect-example",
            "--expect-root",
            "other/data",
            "data",
        ],
    ] {
        assert!(f.run(args, false).is_err());
        assert!(f.actions().is_empty());
        assert!(!f.dir.join("pass-calls").exists());
    }
    f.run(&["open", "--login"], false).unwrap();
    f.run(&["open", "data", "data"], false).unwrap();
    f.run(&[&["open", "--if-open"][..], &backup].concat(), false)
        .unwrap();
    assert_eq!(f.holders(), ["login", "protect-example"]);
    assert_eq!(
        fs::read_to_string(f.dir.join("pass-calls")).unwrap(),
        "called\n"
    );
    let receipt = fs::read_to_string(f.dir.join("dataset/data.json")).unwrap();
    assert!(!receipt.contains("password") && !receipt.contains("data-key"));
    assert!(
        f.run(
            &[
                "close",
                "--as",
                "protect-example",
                "--expect-root",
                "other/data",
                "data"
            ],
            false
        )
        .is_err()
    );
    let policy = f.config.datasets.get_mut("data").unwrap();
    policy.password = None;
    policy.login = false;
    f.run(&["close", "--login"], false).unwrap();
    assert_eq!(f.holders(), ["login", "protect-example"]);
    f.run(&["close", "data"], false).unwrap();
    assert_eq!(f.holders(), ["protect-example"]);
    f.run(&[&["close"][..], &backup].concat(), false).unwrap();
    assert_eq!(f.current()["key"], false);
}

#[test]
fn key_policy_rejects_aliases_overlap_vault_and_invalid_pass_names() {
    let f = Fixture::new();
    let mapping = f.dir.join("datasets.json");
    let base: serde_json::Value = serde_json::from_slice(&fs::read(&mapping).unwrap()).unwrap();
    for (name, root, password) in [
        ("alias", "tank/data", "zfs/data"),
        ("data", "tank/vault/data", "zfs/data"),
        ("secrets", "tank/secrets", "zfs/secrets"),
        ("data", "tank/data", "other/data"),
        ("data", "tank/data", "zfs/../data"),
        ("data", "tank/data", "zfs/-o"),
        ("data", "tank/data", "zfs/"),
    ] {
        let mut value = base.clone();
        value["datasets"][name] =
            serde_json::json!({"root": root, "mounts": [], "password": password});
        fs::write(&mapping, value.to_string()).unwrap();
        assert!(
            Config::read(&mapping, f.uid, f.uid).is_err(),
            "{name} {root} {password}"
        );
    }
}

#[test]
fn a_key_collected_for_a_replaced_root_is_never_loaded() {
    let f = Fixture::data();
    fs::write(f.dir.join("pass-mode"), "recreate").unwrap();
    let error = format!("{:#}", f.run(&["open", "data"], false).unwrap_err());
    assert!(
        error.contains("changed while its key was collected"),
        "{error}"
    );
    assert_eq!(f.current()["key"], false);
    assert!(f.actions().is_empty());
}

#[test]
fn a_piped_key_is_bound_to_the_root_seen_before_it_was_read() {
    let f = Fixture::new();
    fs::write(f.dir.join("recreate-on-read"), "").unwrap();
    let error = format!("{:#}", f.open("safe").unwrap_err());
    assert!(
        error.contains("changed while its key was collected"),
        "{error}"
    );
    assert_eq!(f.current()["key"], false);
    assert!(f.actions().is_empty());
}

#[test]
fn close_never_unmounts_beneath_another_mount() {
    let f = Fixture::new();
    f.open("safe").unwrap();
    let path = f.dir.join("mountinfo");
    let table = fs::read_to_string(&path).unwrap();
    fs::write(
        &path,
        format!(
            "{table}998 21 0:9 / {}/a/inner rw - tmpfs other rw\n",
            f.dir.display()
        ),
    )
    .unwrap();
    let opened = f.actions();
    let error = format!("{:#}", f.close("safe").unwrap_err());
    assert!(error.contains("beneath tank/vault/a"), "{error}");
    assert_eq!(f.actions(), opened);
    assert_eq!(f.current()["key"], true);
    fs::write(&path, table).unwrap();
    f.close("safe").unwrap();
    assert_eq!(f.current()["key"], false);
}

#[test]
fn a_success_that_changed_nothing_keeps_the_step_pending() {
    let f = Fixture::new();
    f.open("safe").unwrap();
    fs::write(f.dir.join("noop"), "unload-key tank/vault").unwrap();
    let error = format!("{:#}", f.close("safe").unwrap_err());
    assert!(error.contains("reported success"), "{error}");
    fs::remove_file(f.dir.join("noop")).unwrap();
    // Another writer may have reloaded the key: never unload it again.
    let error = format!("{:#}", f.close("safe").unwrap_err());
    assert!(error.contains("unfinished storage call"), "{error}");
    assert_eq!(f.current()["key"], true);
    assert_eq!(f.actions().matches("unload-key").count(), 1);
    assert!(f.store().join("vault.json").exists());
}

#[test]
fn an_unknown_outcome_keeps_the_step_pending_and_never_claims_the_key() {
    let f = Fixture::new();
    fs::write(f.dir.join("uncertain"), "").unwrap();
    let error = format!("{:#}", f.open("safe").unwrap_err());
    assert!(error.contains("unknown"), "{error}");
    fs::remove_file(f.dir.join("uncertain")).unwrap();
    // The loaded key is not known to be this hold's: it stays loaded.
    f.open("safe").unwrap();
    f.close("safe").unwrap();
    assert_eq!(f.current()["key"], true);
    assert!(!f.actions().contains("unload-key"));
    assert!(!f.store().join("vault.json").exists());
}

#[test]
fn a_failed_census_is_reported_as_unknown_not_as_evidence() {
    let f = Fixture::new();
    f.open("safe").unwrap();
    fs::write(f.dir.join("refuse"), "unload-key tank/vault").unwrap();
    fs::write(f.dir.join("census-fails"), "").unwrap();
    let error = format!("{:#}", f.close("safe").unwrap_err());
    assert!(error.contains("census failed"), "{error}");
    assert!(!error.contains("No matching mount"), "{error}");
}

#[test]
fn a_writable_member_is_open_only_when_writable() {
    let f = Fixture::new();
    fs::write(f.dir.join("a-readonly"), "").unwrap();
    let error = format!("{:#}", f.open("safe").unwrap_err());
    assert!(error.contains("declared writable"), "{error}");
    assert!(!f.actions().contains("mount tank/vault/a"));
    f.close("safe").unwrap();
    assert_eq!(f.current()["key"], false);
    fs::remove_file(f.dir.join("a-readonly")).unwrap();
    f.open("safe").unwrap();
    let path = f.dir.join("mountinfo");
    let table = fs::read_to_string(&path).unwrap();
    let a = "/a rw - zfs tank/vault/a rw";
    assert!(table.contains(a));
    fs::write(&path, table.replace(a, "/a ro - zfs tank/vault/a ro")).unwrap();
    assert!(f.status().is_err());
    assert!(f.open("other").is_err());
    f.close("safe").unwrap();
    assert_eq!(f.current()["key"], false);
}

#[test]
fn receipts_of_the_previous_dataset_refuse_every_action() {
    let f = Fixture::new();
    let legacy = f.dir.join("legacy");
    refuse_legacy_receipts(&legacy).unwrap();
    fs::create_dir(&legacy).unwrap();
    fs::write(legacy.join("holds.lock"), "").unwrap();
    refuse_legacy_receipts(&legacy).unwrap();
    fs::write(legacy.join("secrets.json"), "{}").unwrap();
    let error = refuse_legacy_receipts(&legacy).unwrap_err().to_string();
    assert!(error.contains("secrets.json"), "{error}");
}

#[test]
fn an_open_without_a_key_for_an_unloaded_tree_leaves_no_hold() {
    // The caller saw the key loaded, and another close unloaded it before
    // this open took its locks.
    let f = Fixture::new();
    let args: Vec<String> = ["open", "--as", "late", "vault"].map(String::from).into();
    let e = InProcess { fixture: &f }.run(&args, None).unwrap_err();
    assert!(e.to_string().contains("none was supplied"), "{e:#}");
    assert!(!f.dir.join("dataset/vault.json").exists());
    assert_eq!(f.actions(), "");
}

#[test]
fn an_image_names_its_snapshot_in_utc() {
    let at = |seconds| {
        dataset::image::snapshot_name(
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds),
        )
        .unwrap()
    };
    assert_eq!(at(1_796_415_307), "image-20261204T201507Z");
    assert_eq!(at(951_782_400), "image-20000229T000000Z");
    assert_eq!(at(0), "image-19700101T000000Z");
    assert_eq!(at(4_107_628_799), "image-21000301T235959Z");
}

#[test]
fn an_image_snapshots_every_member_then_sends_it_without_the_lock() {
    let f = Fixture::new();
    let sent = |f: &Fixture| fs::read_to_string(f.dir.join("sent")).unwrap_or_default();
    // Closed: no key is read or loaded, and no hold changes.
    assert_eq!(
        f.run(&["image", "--expect-root", "tank/vault", "vault"], false)
            .unwrap(),
        0
    );
    let (name, points): (String, BTreeMap<String, u64>) =
        serde_json::from_slice(&fs::read(f.dir.join("snapshots")).unwrap()).unwrap();
    assert!(name.starts_with("image-") && name.ends_with('Z'), "{name}");
    assert_eq!(
        points.keys().map(String::as_str).collect::<Vec<_>>(),
        ["tank/vault", "tank/vault/a", "tank/vault/tools"]
    );
    assert_eq!(sent(&f), format!("tank/vault@{name}\n"));
    assert_eq!(f.actions(), "");
    assert_eq!(f.status().unwrap(), 1);
    // Open: the same, and the hold is untouched.
    assert_eq!(f.open("safe").unwrap(), 0);
    let before = f.actions();
    assert_eq!(f.run(&["image", "vault"], false).unwrap(), 0);
    assert_eq!(f.actions(), before);
    assert_eq!(f.status().unwrap(), 0);
    assert_eq!(sent(&f).lines().count(), 2);
}

#[test]
fn an_image_refuses_a_terminal_a_wrong_root_and_a_tree_unlike_its_declaration() {
    let f = Fixture::new();
    let nothing = |f: &Fixture| {
        assert!(!f.dir.join("snapshots").exists(), "a snapshot was taken");
        assert!(!f.dir.join("sent").exists(), "a stream was sent");
    };
    fs::write(f.dir.join("front-terminal"), "").unwrap();
    let error = f.run(&["image", "vault"], false).unwrap_err();
    assert!(
        error.to_string().contains("redirect standard output"),
        "{error}"
    );
    fs::remove_file(f.dir.join("front-terminal")).unwrap();
    fs::write(f.dir.join("root-terminal"), "").unwrap();
    assert!(f.run(&["image", "vault"], false).is_err());
    fs::remove_file(f.dir.join("root-terminal")).unwrap();
    let error = f
        .run(&["image", "--expect-root", "tank/other", "vault"], false)
        .unwrap_err();
    assert!(error.to_string().contains("expected root"), "{error}");
    // A declared read-only member without readonly=on is refused by the
    // observation, before any snapshot.
    f.change("readonly", serde_json::json!(false));
    assert!(f.run(&["image", "vault"], false).is_err());
    f.change("readonly", serde_json::json!(true));
    nothing(&f);
    // An unfinished snapshot sends nothing.
    fs::write(f.dir.join("capture-fails"), "").unwrap();
    assert!(f.run(&["image", "vault"], false).is_err());
    nothing(&f);
}

#[test]
fn a_failed_send_or_a_snapshot_replaced_during_it_fails_the_image() {
    let f = Fixture::new();
    fs::write(f.dir.join("send-fails"), "").unwrap();
    assert!(f.run(&["image", "vault"], false).is_err());
    fs::remove_file(f.dir.join("send-fails")).unwrap();
    fs::write(f.dir.join("resnap"), "").unwrap();
    let error = f.run(&["image", "vault"], false).unwrap_err();
    assert!(
        error.to_string().contains("changed during the send"),
        "{error}"
    );
    fs::remove_file(f.dir.join("resnap")).unwrap();
    // A member replaced at the same name during the send fails it too.
    fs::write(f.dir.join("replace-during-send"), "").unwrap();
    let error = f.run(&["image", "vault"], false).unwrap_err();
    assert!(
        error.to_string().contains("changed during the send"),
        "{error}"
    );
}

#[test]
fn mounts_changed_during_the_send_leave_the_image_whole() {
    let f = Fixture::new();
    fs::write(f.dir.join("open-during-send"), "").unwrap();
    assert_eq!(f.run(&["image", "vault"], false).unwrap(), 0);
    // The tree is left partly open, which an observation refuses.
    let error = f.run(&["image", "vault"], false).unwrap_err();
    assert!(
        !error.to_string().contains("changed during the send"),
        "{error}"
    );
}
