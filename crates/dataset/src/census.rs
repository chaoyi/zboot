//! Mount namespaces other than the root half's own that still mount a
//! filesystem using a key. ZFS keeps the key while any namespace mounts one,
//! and a copy made with private propagation never receives the host's
//! unmount. Copied into a less privileged user namespace, such a mount is
//! also locked against unmounting from outside. This census only explains a
//! refusal ZFS has already made: it reads, and never signals.

use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

/// Decode the kernel's `\ooo` escapes; refuse any other backslash.
fn decode(field: &str) -> Result<String, ()> {
    let mut out = Vec::with_capacity(field.len());
    let mut rest = field.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        if byte != b'\\' {
            out.push(byte);
            rest = tail;
            continue;
        }
        let digits = tail.get(..3).ok_or(())?;
        if !digits.iter().all(|d| (b'0'..=b'7').contains(d)) || digits[0] > b'3' {
            return Err(());
        }
        out.push(digits.iter().fold(0, |v, d| v * 8 + (d - b'0')));
        rest = &tail[3..];
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Why a key stayed loaded, naming what still holds it.
pub fn explain(root: &str, holders: &[String]) -> String {
    if holders.is_empty() {
        return format!(
            "the key of {root} is still loaded. No matching mount was found in the process \
             namespaces inspected. A namespace held by a file descriptor, a bind mount or \
             a running ZFS send can also keep the key in use. Release the holder and retry the close"
        );
    }
    format!(
        "the key of {root} is still loaded. Another mount namespace retains a filesystem \
         using this key. Let the owning workload finish or shut it down normally, then \
         repeat the same close. Observed namespace members:\n  {}",
        holders.join("\n  ")
    )
}

/// The members a namespace still mounts and how its copy propagates.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Copy {
    pub paths: Vec<String>,
    pub propagation: &'static str,
}

/// ZFS mounts in one mountinfo text of a filesystem in `users`, or of a
/// snapshot of one. Malformed lines are skipped: the census explains a
/// refusal and must not fail on one odd process.
pub fn copy(mountinfo: &str, users: &BTreeSet<String>) -> Copy {
    let mut found = Copy::default();
    for line in mountinfo.lines() {
        let f: Vec<_> = line.split_whitespace().collect();
        let Some(split) = f.iter().position(|s| *s == "-") else {
            continue;
        };
        if split < 6 || f.len() != split + 4 || f[split + 1] != "zfs" {
            continue;
        }
        let (Ok(source), Ok(path)) = (decode(f[split + 2]), decode(f[4])) else {
            continue;
        };
        let filesystem = source.split_once('@').map_or(source.as_str(), |(f, _)| f);
        if !users.contains(filesystem) {
            continue;
        }
        let tags = &f[6..split];
        let propagation = if tags.iter().any(|t| t.starts_with("master:")) {
            "slave"
        } else if tags.iter().any(|t| t.starts_with("shared:")) {
            "shared"
        } else {
            "private"
        };
        // The weakest link decides: one private copy keeps the key.
        if found.propagation != "private" {
            found.propagation = propagation;
        }
        found.paths.push(clean(&path));
    }
    found
}

struct Member {
    pid: u32,
    comm: String,
    uid: String,
    unit: String,
    age: Option<u64>,
}

/// Names and paths reach a terminal: no control character may rewrite it.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn member(dir: &Path, pid: u32, uptime: Option<f64>, ticks: f64) -> Member {
    let read = |name: &str| fs::read_to_string(dir.join(name)).unwrap_or_default();
    let uid = read("status")
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|v| v.split_whitespace().next().map(str::to_string))
        .unwrap_or_else(|| "?".into());
    let unit = read("cgroup")
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .and_then(|p| p.rsplit('/').next().map(str::to_string))
        .filter(|u| !u.is_empty())
        .map_or_else(|| "?".into(), |u| clean(&u));
    // The start time is field 22, counted after the parenthesized name.
    let stat = read("stat");
    let started = stat
        .rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().nth(19))
        .and_then(|t| t.parse::<f64>().ok());
    let age = match (uptime, started) {
        (Some(up), Some(start)) if ticks > 0.0 => Some((up - start / ticks).max(0.0) as u64),
        _ => None,
    };
    Member {
        pid,
        comm: clean(read("comm").trim()),
        uid,
        unit,
        age,
    }
}

fn duration(seconds: u64) -> String {
    match seconds {
        s if s >= 86400 => format!("{}d{}h", s / 86400, s % 86400 / 3600),
        s if s >= 3600 => format!("{}h{}m", s / 3600, s % 3600 / 60),
        s if s >= 60 => format!("{}m", s / 60),
        s => format!("{s}s"),
    }
}

/// One line per namespace, other than this process's own, that still mounts
/// one of `users`.
#[allow(unsafe_code)]
pub fn scan(users: &BTreeSet<String>) -> Result<Vec<String>> {
    let own = fs::read_link("/proc/self/ns/mnt")?;
    let own_user = fs::read_link("/proc/self/ns/user")?;
    let uptime = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|t| t.split_whitespace().next()?.parse::<f64>().ok());
    // SAFETY: sysconf has no preconditions.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
    scan_proc(Path::new("/proc"), &own, &own_user, users, uptime, ticks)
}

#[derive(Default)]
struct Space {
    found: Option<(Copy, bool)>,
    count: usize,
    members: Vec<String>,
}

fn scan_proc(
    proc: &Path,
    own: &Path,
    own_user: &Path,
    users: &BTreeSet<String>,
    uptime: Option<f64>,
    ticks: f64,
) -> Result<Vec<String>> {
    let mut spaces: BTreeMap<PathBuf, Space> = BTreeMap::new();
    for entry in fs::read_dir(proc)? {
        let entry = entry?;
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse().ok()) else {
            continue;
        };
        // Hold the process directory so that none of the reads below can
        // resolve to a replacement process after exit and PID reuse.
        let Ok(handle) = fs::File::open(entry.path()) else {
            continue;
        };
        let dir = PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()));
        let mount_ns = dir.join("ns/mnt");
        let Ok(ns) = fs::read_link(&mount_ns) else {
            continue;
        };
        if ns == own {
            continue;
        }
        let space = spaces.entry(ns.clone()).or_default();
        // A chroot can hide mounts even inside this namespace. Try every
        // available member until one actually shows a matching mount.
        let mut found = None;
        if space.found.is_none()
            && let Ok(text) = fs::read_to_string(dir.join("mountinfo"))
        {
            let mounts = copy(&text, users);
            if !mounts.paths.is_empty() {
                let foreign_user = fs::read_link(dir.join("ns/user")).is_ok_and(|u| u != own_user);
                found = Some((mounts, foreign_user));
            }
        }
        let m = (space.members.len() < 6).then(|| member(&dir, pid, uptime, ticks));
        if fs::read_link(&mount_ns).ok().as_ref() != Some(&ns) {
            continue;
        }
        if let Some(found) = found {
            space.found = Some(found);
        }
        space.count += 1;
        if let Some(m) = m {
            space.members.push(format!(
                "{} {} (uid {}, {}{})",
                m.pid,
                m.comm,
                m.uid,
                m.unit,
                m.age
                    .map(|a| format!(", running {}", duration(a)))
                    .unwrap_or_default()
            ));
        }
    }
    let mut lines = Vec::new();
    for (ns, space) in spaces {
        let Some((found, foreign_user)) = space.found else {
            continue;
        };
        let locked = if foreign_user {
            ", in another user namespace, so likely locked against unmounting from outside"
        } else {
            ""
        };
        let mut members = space.members;
        if space.count > members.len() {
            members.push(format!("and {} more", space.count - members.len()));
        }
        lines.push(format!(
            "{} ({} copy{locked}) mounts {}; processes: {}",
            ns.display(),
            found.propagation,
            found.paths.join(", "),
            members.join("; ")
        ));
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("dataset-census-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn users(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn copy_matches_the_keys_users_and_their_snapshots_only() {
        let text = "\
1579 1500 0:205 / /home/u/.gnupg rw,noatime - zfs pool/secrets/gnupg rw
1580 1500 0:206 / /home/u/.sops rw,noatime master:7 - zfs pool/secrets/sops rw
1581 1500 0:207 / /snap ro - zfs pool/secrets@daily ro
1582 1500 0:208 / /other rw - zfs pool/secretsX rw
1583 1500 0:209 / /tmp rw - tmpfs pool/secrets rw
1584 1500 0:210 / /own rw - zfs pool/secrets/own rw
1585 1500 0:211 / /clone rw - zfs pool/elsewhere/clone rw
1586 1500 0:212 / /home/u/with\\040space rw shared:3 - zfs pool/secrets rw
malformed line
";
        // pool/secrets/own has its own encryption root; the clone uses the key.
        let key = users(&[
            "pool/secrets",
            "pool/secrets/gnupg",
            "pool/secrets/sops",
            "pool/elsewhere/clone",
        ]);
        let found = copy(text, &key);
        assert_eq!(
            found.paths,
            [
                "/home/u/.gnupg",
                "/home/u/.sops",
                "/snap",
                "/clone",
                "/home/u/with space"
            ]
        );
        assert_eq!(found.propagation, "private");
        let slave = copy(
            "1 1 0:1 / /s rw master:7 - zfs pool/secrets/sops rw\n",
            &key,
        );
        assert_eq!(slave.propagation, "slave");
        assert_eq!(
            copy("1 1 0:1 / /s rw - zfs pool/other rw\n", &key),
            Copy::default()
        );
    }

    #[test]
    fn names_and_paths_cannot_carry_terminal_controls() {
        assert_eq!(clean("qemu\n9 innocent\x1b[2K"), "qemu?9 innocent?[2K");
        let found = copy(
            "1 1 0:1 / /a\\012b rw - zfs pool/secrets rw\n",
            &users(&["pool/secrets"]),
        );
        assert_eq!(found.paths, ["/a?b"]);
    }

    #[test]
    fn durations_read_at_a_glance() {
        assert_eq!(duration(42), "42s");
        assert_eq!(duration(125), "2m");
        assert_eq!(duration(3 * 3600 + 21 * 60), "3h21m");
        assert_eq!(duration(2 * 86400 + 5 * 3600), "2d5h");
    }

    #[test]
    fn chrooted_members_do_not_hide_a_later_members_mount() {
        use std::os::unix::fs::symlink;
        let proc = Scratch::new();
        for pid in 1..=8 {
            let dir = proc.path().join(pid.to_string());
            fs::create_dir_all(dir.join("ns")).unwrap();
            symlink("mnt:[2]", dir.join("ns/mnt")).unwrap();
            fs::write(dir.join("comm"), "worker").unwrap();
            fs::write(dir.join("mountinfo"), "").unwrap();
        }
        let last = fs::read_dir(proc.path()).unwrap().last().unwrap().unwrap();
        fs::write(
            last.path().join("mountinfo"),
            "1 1 0:1 / /x rw - zfs pool/key rw\n",
        )
        .unwrap();
        let lines = scan_proc(
            proc.path(),
            Path::new("mnt:[1]"),
            Path::new("user:[1]"),
            &users(&["pool/key"]),
            None,
            0.0,
        )
        .unwrap();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("mounts /x"));
        assert!(lines[0].contains("and 2 more"));
    }

    #[test]
    fn scan_finds_nothing_for_a_key_no_process_mounts() {
        assert!(
            scan(&users(&["pool-that-does-not-exist/x"]))
                .unwrap()
                .is_empty()
        );
    }
}
