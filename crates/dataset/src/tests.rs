use super::*;
use std::{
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
if tool == "sudo":
    assert args[:2] == ["-n","--"] and Path(args[2]) == home/"helper"
    os.execv(args[2], args[2:])
state = json.loads((home/"storage").read_text())
root = "tank/data" if (home/"use-data").exists() else "tank/vault"
members = [root, root+"/a", root+"/tools"]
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
        print(name,"filesystem",i+41,7,i+89,root,"available" if state["key"] else "unavailable",
            "yes" if name in state["mounts"] else "no",point,"on",
            "on" if i==2 and state["readonly"] else "off","passphrase",sep="\t")
elif tool == "helper":
    if args[0] == "check-mount":
        verb, name = args
        assert state["key"] and name in state["mounts"]
        sys.exit(0)
    op,verb,name,expected_root,raw,expected_mount = args
    assert op=="dataset-effect" and expected_root==root
    i=members.index(name)
    point = "none" if i == 0 else str(home/name.rsplit("/",1)[1])
    assert json.loads(raw)=={"pool":60,"guid":i+41,"created":7,"object":i+89,"point":point,"readonly":bool(i==2 and state["readonly"])}
    if (home/"race-key").exists() and verb.startswith("load-"):
        state["key"]=True
        save()
    if (home/"replace-mount").exists() and verb=="unmount":
        state["mounts"][name]+=500
        save()
    if int(expected_mount)!=state["mounts"].get(name,0): sys.exit(1)
    with (home/"actions").open("a") as f: print(verb,name,file=f)
    if (home/"refuse").exists() and (home/"refuse").read_text() == verb+" "+name: sys.exit(1)
    if verb in ("load-prompt","load-stdin"):
        if state["key"]: sys.exit(1)
        assert name==root and (verb=="load-prompt")==sys.stdin.isatty()
        if verb=="load-stdin": assert sys.stdin.buffer.read() == b"throwaway\n"
        else: assert sys.stdin.buffer.readline() == b"throwaway\n"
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
    print(json.dumps({"mount_id":state["mounts"].get(name) if verb.startswith("mount") else None}))
else: raise ValueError(tool)
"#;

static NEXT: AtomicU32 = AtomicU32::new(0);
// One fixture at a time. A child another test thread spawns holds copies of
// every descriptor until it execs, the fixture's lock file among them, and
// the flock lives on in that copy after the test closes its own; its next
// open then meets "another operation holds the dataset lock". Under host
// load that window is long enough to fail most runs.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
struct Fixture {
    dir: PathBuf,
    config: Config,
    native: Native,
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
        Native {
            pass: dir.join("pass"),
            zfs: dir.join("zfs"),
            zpool: dir.join("zpool"),
            sudo: dir.join("sudo"),
            helper: dir.join("helper"),
            mountinfo: dir.join("mountinfo"),
        }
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
        for tool in ["zfs", "zpool", "helper", "sudo"] {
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
        let native = Self::native(&dir);
        Self {
            dir,
            config,
            native,
            uid,
            _serial: serial,
        }
    }
    fn run(&self, args: &[&str], require_closed: bool) -> Result<u8> {
        let cli = Cli::try_parse_from(std::iter::once("dataset").chain(args.iter().copied()))?;
        execute(
            cli.action,
            &self.config,
            &self.dir,
            self.uid,
            &self.native,
            require_closed,
            |key| {
                Ok(match key {
                    Key::Stdin => piped_key(b"throwaway\n".as_slice())?,
                    Key::Prompt => Source::Prompt { terminal: false },
                })
            },
        )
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
fn empty_and_oversized_piped_keys_are_refused_without_prompting() {
    for bytes in [b"".as_slice(), &[0; 65537]] {
        assert!(piped_key(bytes).is_err());
    }
    for bytes in [b"\n".as_slice(), b"\r\n", b"\nsecond line"] {
        assert!(piped_key(bytes).unwrap().check("passphrase", true).is_err());
    }
    assert!(
        piped_key(&[b'\n'; 32][..])
            .unwrap()
            .check("raw", true)
            .is_ok()
    );
    assert!(matches!(
        piped_key(b"throwaway\n".as_slice()).unwrap(),
        Source::Stdin(_)
    ));
}

#[test]
fn holds_from_separate_safe_runtimes_and_untagged_manual_calls_are_distinct() {
    let f = Fixture::new();
    let store = custody::Store::lock(&f.dir, f.uid, "vault").unwrap();
    let tree = &f.config.datasets["vault"].tree;
    let a = hold_name("safe", Some("safe-a.service")).unwrap();
    let b = hold_name("safe", Some("safe-b.service")).unwrap();
    for owner in [&a, &b] {
        custody::open(
            &store,
            &f.native,
            tree,
            owner,
            false,
            custody::OpenKey::Explicit(piped_key(b"throwaway\n".as_slice()).unwrap()),
        )
        .unwrap();
    }
    custody::close(&store, &f.native, tree, "safe").unwrap();
    custody::close(&store, &f.native, tree, &a).unwrap();
    assert_eq!(f.actions().lines().count(), 3);
    custody::close(&store, &f.native, tree, &b).unwrap();
    assert_eq!(f.current()["key"], false);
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
fn an_external_opener_cannot_supply_a_fresh_recovery_prompt() {
    let f = Fixture::new();
    let store = custody::Store::lock(&f.dir, f.uid, "vault").unwrap();
    let tree = &f.config.datasets["vault"].tree;
    fs::write(f.dir.join("race-key"), "").unwrap();
    assert!(
        custody::open(
            &store,
            &f.native,
            tree,
            "safe",
            true,
            custody::OpenKey::Explicit(Source::Prompt { terminal: true })
        )
        .is_err()
    );
    assert_eq!(f.current()["key"], true);
    assert!(
        custody::open(
            &store,
            &f.native,
            tree,
            "safe",
            true,
            custody::OpenKey::Explicit(Source::Prompt { terminal: true })
        )
        .is_err()
    );
    custody::close(&store, &f.native, tree, "safe").unwrap();
    assert_eq!(f.current()["key"], true);
    assert!(!f.actions().contains("unload-key"));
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
fn a_fresh_prompt_reaches_only_the_fixture_helpers_terminal() {
    const NAME: &str = "tests::a_fresh_prompt_reaches_only_the_fixture_helpers_terminal";
    const FIXTURE: &str = "DATASET_TEST_PTY_FIXTURE";
    if let Some(path) = std::env::var_os(FIXTURE) {
        let dir = Path::new(&path);
        let uid = rustix::process::getuid().as_raw();
        let cfg = Config::read(&dir.join("datasets.json"), uid, uid).unwrap();
        let args = Cli::try_parse_from([
            "dataset", "open", "--key", "prompt", "--as", "safe", "vault",
        ])
        .unwrap();
        assert_eq!(
            execute(
                args.action,
                &cfg,
                dir,
                uid,
                &Fixture::native(dir),
                true,
                input
            )
            .unwrap(),
            0
        );
        return;
    }
    let f = Fixture::new();
    // The child runs the ordinary prompt input code on a private terminal.
    // Only the fake helper consumes what the parent writes on its master.
    let script = "import os,pty,subprocess,sys\nm,s=pty.openpty()\nos.write(m,b'throwaway\\n')\nsys.exit(subprocess.run(sys.argv[1:],stdin=s,timeout=15).returncode)";
    let mut cmd = std::process::Command::new("/usr/bin/python3");
    cmd.args(["-I", "-c", script])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", NAME])
        .env(FIXTURE, &f.dir);
    assert!(
        zfs_tools::engine::native::announced(&mut cmd)
            .status()
            .unwrap()
            .success()
    );
    assert!(f.actions().starts_with("load-prompt tank/vault\n"));
    f.close("safe").unwrap();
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
            &f.native.pass,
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
sys.stdout.buffer.write(b"throwaway\n")
if mode == "failed":
    print("fixture-sensitive-diagnostic", file=sys.stderr)
    sys.exit(3)
"#,
        )
        .unwrap();
        fs::set_permissions(&f.native.pass, fs::Permissions::from_mode(0o700)).unwrap();
        f
    }
    fn holders(&self) -> Vec<String> {
        let store = custody::Store::lock(&self.dir, self.uid, "data").unwrap();
        dataset_status(&store, &self.native, &self.config.datasets["data"].tree)
            .unwrap()
            .1
    }
}

#[test]
fn named_open_requires_verified_producer_and_complete_state() {
    for failure in ["empty", "large", "failed", "race"] {
        let f = Fixture::data();
        fs::write(f.dir.join("pass-mode"), failure).unwrap();
        let error = f.run(&["open", "data"], false).unwrap_err();
        assert!(!format!("{error:#}").contains("throwaway"));
        assert!(!format!("{error:#}").contains("fixture-sensitive"));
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
