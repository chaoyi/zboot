//! The disk choice. `wipe`, a whole-disk `deploy` and `restore SOURCE` with
//! DISK left out, on a terminal (stdin and stdout) and without `--json` or
//! `--confirm`, list every whole disk with what it holds and take the number
//! of one that can be chosen. The plan and its typed confirmation then follow
//! exactly as with DISK given. Anywhere else DISK stays required, with the
//! same usage error.
use super::grammar::{Cli, Verb};
use crate::disk_use;
use std::{
    error::Error,
    ffi::OsString,
    io::{self, BufRead, IsTerminal, Write},
};

/// What stands for DISK while the rest of the command line is checked. Only
/// [`probe`]'s mark makes it a disk to choose; typed, it is an ordinary path,
/// which the planner refuses.
const PLACEHOLDER: &str = "/dev/zboot-disk-to-choose";

/// The verb's DISK field, for a verb that may choose it.
fn disk_field(command: &mut Verb) -> Option<&mut String> {
    match command {
        Verb::Wipe { disk, .. } => Some(disk),
        Verb::Restore { disk, .. } => Some(disk),
        Verb::Deploy {
            into: None,
            disk: Some(disk),
            image: None,
            ..
        } => Some(disk),
        _ => None,
    }
}

/// Whether DISK is still to be chosen: only a [`probe`] marks it so.
pub(crate) fn pending(cli: &Cli) -> bool {
    cli.choose_disk
}

/// `args` parsed with a placeholder for DISK, when a missing DISK is the
/// only thing `error` reports, and marked as a disk to choose. The terminal
/// and the options are not looked at.
pub(crate) fn probe(args: &[OsString], error: &clap::Error) -> Option<Cli> {
    if error.kind() != clap::error::ErrorKind::MissingRequiredArgument
        || args.iter().any(|arg| arg == "--")
    {
        return None;
    }
    let mut probe = args.to_vec();
    probe.extend(["--".into(), PLACEHOLDER.into()]);
    let mut cli = Cli::parse_from_args(probe).ok()?;
    // The placeholder must have landed in DISK, not in another argument.
    if disk_field(&mut cli.command)? != PLACEHOLDER {
        return None;
    }
    cli.choose_disk = true;
    Some(cli)
}

/// [`probe`], when the choice applies: stdin and stdout are a terminal
/// (`terminal`), and there is no `--json` and no `--confirm`.
pub(crate) fn missing_disk(args: &[OsString], error: &clap::Error, terminal: bool) -> Option<Cli> {
    let cli = probe(args, error)?;
    let confirm = match &cli.command {
        Verb::Wipe { consent, .. }
        | Verb::Restore { consent, .. }
        | Verb::Deploy { consent, .. } => consent.confirm.is_some(),
        _ => true,
    };
    (terminal && !cli.json && !confirm).then_some(cli)
}

pub(crate) fn terminal() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

/// What tells a listed disk from another disk that later takes its path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Identity {
    /// The kernel's `maj:min`.
    pub device_number: String,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub wwn: Option<String>,
    pub bytes: Option<u64>,
}

impl Identity {
    fn of(disk: &crate::device::Block) -> Self {
        Self {
            device_number: disk.device_number.clone(),
            model: crate::device::clean(&disk.model),
            serial: crate::device::clean(&disk.serial),
            wwn: crate::device::clean(&disk.wwn),
            bytes: disk.size,
        }
    }
}

/// Refused unless the whole disk at `path` now, `now`, is the one the list
/// showed there: a disk swapped in between may take the same path.
pub(crate) fn unchanged(
    path: &str,
    listed: &Identity,
    now: Option<&Identity>,
) -> Result<(), String> {
    let again = "nothing changed; run the command again to choose";
    let Some(now) = now else {
        return Err(format!(
            "the disk at {path} is gone since the list; {again}"
        ));
    };
    let text = |value: &Option<String>| value.clone().unwrap_or_else(|| "none".into());
    let size = |bytes: Option<u64>| bytes.map_or("unknown".into(), crate::device::size);
    let (mut was_size, mut now_size) = (size(listed.bytes), size(now.bytes));
    if was_size == now_size && listed.bytes != now.bytes {
        let exact = |bytes: Option<u64>| bytes.map_or("unknown".into(), |b| format!("{b} bytes"));
        (was_size, now_size) = (exact(listed.bytes), exact(now.bytes));
    }
    let changes: Vec<String> = [
        ("serial", text(&listed.serial), text(&now.serial)),
        ("WWN", text(&listed.wwn), text(&now.wwn)),
        ("model", text(&listed.model), text(&now.model)),
        ("size", was_size, now_size),
        (
            "device number",
            listed.device_number.clone(),
            now.device_number.clone(),
        ),
    ]
    .into_iter()
    .filter(|(_, was, is)| was != is)
    .map(|(what, was, is)| format!("{what} {was}, now {is}"))
    .collect();
    if changes.is_empty() {
        return Ok(());
    }
    Err(format!(
        "the disk at {path} changed since the list ({}); {again}",
        changes.join("; ")
    ))
}

/// One whole disk as the choice shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Row {
    pub path: String,
    pub identity: Identity,
    pub holds: Vec<String>,
    /// Why this command cannot take the disk; such a disk has no number.
    pub refused: Option<String>,
}

/// The listing, numbering only the disks that can be chosen.
pub(crate) fn render(rows: &[Row], purpose: &str) -> String {
    use zfs_tools::engine::escape_display as shown;
    let mut text = format!("Disks for {purpose}:\n");
    let mut number = 0;
    for row in rows {
        let mark = if row.refused.is_none() {
            number += 1;
            format!("{number:>3})")
        } else {
            "  -)".into()
        };
        text.push_str(&format!(
            "{mark} {}  {}, serial {}, {}\n",
            shown(&row.path),
            shown(row.identity.model.as_deref().unwrap_or("unknown model")),
            shown(row.identity.serial.as_deref().unwrap_or("none")),
            row.identity
                .bytes
                .map_or("size unknown".into(), crate::device::size)
        ));
        if let Some(reason) = &row.refused {
            text.push_str(&format!("       cannot be chosen: {}\n", shown(reason)));
        }
        if row.holds.is_empty() {
            text.push_str("       no partitions\n");
        }
        for line in &row.holds {
            text.push_str(&format!("       {line}\n"));
        }
    }
    text
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// The index into the rows.
    Chosen(usize),
    Cancel,
    Again(String),
}

/// The disk a typed line names: the number of one that can be chosen.
pub(crate) fn answer(line: &str, rows: &[Row]) -> Answer {
    let typed = line.trim();
    if typed.is_empty() {
        return Answer::Cancel;
    }
    let choosable: Vec<usize> = (0..rows.len())
        .filter(|&i| rows[i].refused.is_none())
        .collect();
    match typed.parse::<usize>() {
        Ok(number) if (1..=choosable.len()).contains(&number) => {
            Answer::Chosen(choosable[number - 1])
        }
        _ => Answer::Again(format!(
            "Type a number from 1 to {}, or press Enter to cancel.",
            choosable.len()
        )),
    }
}

/// Show `rows` and read the operator's choice from `input`: the chosen
/// row, or `Unconfirmed` when they cancel or input ends.
pub(crate) fn ask<'a>(
    rows: &'a [Row],
    purpose: &str,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<&'a Row, Box<dyn Error>> {
    write!(output, "{}", render(rows, purpose))?;
    if rows.iter().all(|row| row.refused.is_some()) {
        output.flush()?;
        return Err(format!("no disk can be chosen for {purpose}; nothing changed").into());
    }
    loop {
        write!(output, "Type the disk's number, or press Enter to cancel: ")?;
        output.flush()?;
        let mut line = String::new();
        if input.read_line(&mut line)? == 0 || !line.ends_with('\n') {
            writeln!(output)?;
            writeln!(output, "Cancelled; nothing changed.")?;
            return Err(crate::consent::Unconfirmed.into());
        }
        match answer(&line, rows) {
            Answer::Chosen(index) => {
                writeln!(
                    output,
                    "Chosen: {}\n",
                    zfs_tools::engine::escape_display(&rows[index].path)
                )?;
                return Ok(&rows[index]);
            }
            Answer::Cancel => {
                writeln!(output, "Cancelled; nothing changed.")?;
                return Err(crate::consent::Unconfirmed.into());
            }
            Answer::Again(hint) => writeln!(output, "{hint}")?,
        }
    }
}

/// What the choice is for, in the listing's heading.
fn purpose(command: &Verb) -> String {
    match command {
        Verb::Wipe { .. } => "wipe, which erases the disk".into(),
        Verb::Deploy { .. } => "deploy, which erases the disk and installs on it".into(),
        Verb::Restore { source, .. } => format!(
            "restore of {}, which erases the disk and restores onto it",
            zfs_tools::engine::escape_display(source)
        ),
        _ => String::new(),
    }
}

/// Why `command` cannot take the disk at `path`, by its own planner: the
/// erase admission for wipe and deploy (in the UKI, with the read-only pools
/// wholly on the disk exported after the answer), restore's whole plan for
/// restore. Nothing changes.
fn refusal(command: &Verb, path: &str) -> Option<String> {
    let result: Result<(), Box<dyn Error>> = match command {
        Verb::Wipe { .. } | Verb::Deploy { .. } => {
            if super::access::Env::detect() == super::access::Env::Uki {
                crate::device::DiskScope::plan(path)
                    .map(drop)
                    .map_err(Into::into)
            } else {
                crate::device::plan(path).map(drop).map_err(Into::into)
            }
        }
        Verb::Restore {
            source,
            keep,
            pool,
            esp,
            swap,
            ..
        } => crate::restore::plan(
            &mut super::recovery::restore_backend(),
            &crate::restore::Request {
                source: source.clone(),
                disk: path.into(),
                keep: keep.clone(),
                pool: pool.clone(),
                esp_bytes: *esp,
                swap_bytes: *swap,
            },
            &crate::restore::new_id(),
        )
        .map(drop)
        .map_err(Into::into),
        _ => Ok(()),
    };
    result.err().map(|error| error.to_string())
}

/// Every whole disk now, with what it holds and whether `command` can take it.
fn rows(command: &Verb) -> Result<Vec<Row>, Box<dyn Error>> {
    let landscape = crate::device::observe_landscape()?;
    let pools = disk_use::observe_pools();
    let loaders = disk_use::observe_loaders(
        landscape
            .blockdevices
            .iter()
            .filter(|block| block.kind == "disk"),
    );
    Ok(landscape
        .blockdevices
        .iter()
        .filter(|block| block.kind == "disk")
        .map(|disk| Row {
            path: disk.path.clone(),
            identity: Identity::of(disk),
            holds: disk_use::describe(&disk_use::items(disk, &pools, &loaders)),
            refused: refusal(command, &disk.path),
        })
        .collect())
}

/// List the disks, take the operator's choice and put it in for DISK, once
/// the disk at its path is seen to be still the one listed.
pub(crate) fn choose(cli: &mut Cli) -> Result<(), Box<dyn Error>> {
    if !pending(cli) {
        return Err("the command has no disk to choose".into());
    }
    let rows = rows(&cli.command)?;
    let purpose = purpose(&cli.command);
    let mut input = io::BufReader::with_capacity(1, std::fs::File::open("/proc/self/fd/0")?);
    let chosen = ask(&rows, &purpose, &mut input, &mut crate::output::stdout())?;
    let landscape = crate::device::observe_landscape()?;
    let now = landscape
        .blockdevices
        .iter()
        .find(|block| block.kind == "disk" && block.path == chosen.path)
        .map(Identity::of);
    unchanged(&chosen.path, &chosen.identity, now.as_ref())?;
    let disk = disk_field(&mut cli.command).ok_or("the command has no disk to choose")?;
    *disk = chosen.path.clone();
    cli.choose_disk = false;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Vec<OsString> {
        std::iter::once("zboot")
            .chain(line.split_whitespace())
            .map(OsString::from)
            .collect()
    }
    fn missing(line: &str, terminal: bool) -> Option<Cli> {
        let args = args(line);
        let error = Cli::parse_from_args(args.clone()).err()?;
        missing_disk(&args, &error, terminal)
    }

    #[test]
    fn only_a_missing_disk_on_a_terminal_without_json_or_confirm_is_chosen() {
        for line in [
            "wipe",
            "wipe --dry-run",
            "deploy --empty --pool bpool",
            "deploy --tar root.tar --overlay ./host --hostname box",
            "restore rpool/ROOT/default",
            "restore rpool/ROOT/default --keep rpool/home --pool rpool2",
        ] {
            assert!(missing(line, true).is_some(), "{line}");
            // Without a terminal the usage error stands.
            assert!(missing(line, false).is_none(), "{line}");
        }
        for line in [
            "wipe --json",
            "wipe --confirm TOKEN",
            "deploy --empty --json",
            "deploy --empty --confirm TOKEN",
            "restore rpool/ROOT/default --json",
            // Something besides DISK is missing.
            "restore",
            "deploy --pool bpool",
            // An image is not a disk.
            "deploy --image f.img",
            "sync rpool/ROOT/default",
            "wipe --",
        ] {
            assert!(missing(line, true).is_none(), "{line}");
        }
        // The usage error itself is clap's, unchanged.
        let error = Cli::parse_from_args(args("wipe")).unwrap_err();
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
    }

    fn identity(serial: Option<&str>) -> Identity {
        Identity {
            device_number: "259:0".into(),
            model: Some("Samsung SSD 990 PRO 2TB".into()),
            serial: serial.map(Into::into),
            wwn: None,
            bytes: Some(2_000_398_934_016),
        }
    }
    fn row(path: &str, refused: Option<&str>) -> Row {
        Row {
            path: path.into(),
            identity: identity(Some(&format!("S7{}", path.len()))),
            holds: vec!["pool bpool (imported read-only): 3 datasets".into()],
            refused: refused.map(Into::into),
        }
    }

    #[test]
    fn refused_disks_are_listed_with_their_reason_and_no_number() {
        let rows = [
            row(
                "/dev/nvme0n1",
                Some("the target disk holds the running system"),
            ),
            row("/dev/nvme1n1", None),
            row("/dev/sda", None),
        ];
        let text = render(&rows, "wipe, which erases the disk");
        assert!(
            text.contains("  -) /dev/nvme0n1  Samsung SSD 990 PRO 2TB, serial S712, "),
            "{text}"
        );
        assert!(
            text.contains("       cannot be chosen: the target disk holds the running system\n")
        );
        assert!(text.contains("  1) /dev/nvme1n1"), "{text}");
        assert!(text.contains("  2) /dev/sda"), "{text}");
        assert!(text.contains("       pool bpool (imported read-only): 3 datasets\n"));
        assert_eq!(answer("1\n", &rows), Answer::Chosen(1));
        assert_eq!(answer(" 2 \n", &rows), Answer::Chosen(2));
        assert_eq!(answer("\n", &rows), Answer::Cancel);
        for typed in ["0", "3", "-1", "nvme0n1", "/dev/nvme0n1"] {
            assert!(matches!(answer(typed, &rows), Answer::Again(_)), "{typed}");
        }
    }

    #[test]
    fn the_answer_is_asked_again_until_a_number_or_enter() {
        let rows = [
            row("/dev/nvme0n1", Some("in use")),
            row("/dev/nvme1n1", None),
        ];
        let mut output = Vec::new();
        let chosen = ask(&rows, "wipe", &mut io::Cursor::new("7\n1\n"), &mut output).unwrap();
        assert_eq!(chosen.path, "/dev/nvme1n1");
        let text = String::from_utf8(output).unwrap();
        assert!(
            text.contains("Type a number from 1 to 1, or press Enter to cancel."),
            "{text}"
        );
        assert!(text.ends_with("Chosen: /dev/nvme1n1\n\n"), "{text}");
        for typed in ["\n", "", "1"] {
            let error =
                ask(&rows, "wipe", &mut io::Cursor::new(typed), &mut Vec::new()).unwrap_err();
            assert!(error.is::<crate::consent::Unconfirmed>(), "{typed:?}");
        }
        // Nothing to choose: the list, then a refusal before any question.
        let mut output = Vec::new();
        let error = ask(&rows[..1], "wipe", &mut io::Cursor::new("1\n"), &mut output).unwrap_err();
        assert!(error.to_string().contains("no disk can be chosen"));
        assert!(
            !String::from_utf8(output)
                .unwrap()
                .contains("Type the disk's number")
        );
    }

    #[test]
    fn a_disk_swapped_in_at_the_chosen_path_is_refused() {
        let listed = identity(Some("S7X"));
        assert_eq!(unchanged("/dev/sda", &listed, Some(&listed)), Ok(()));
        // Another disk took the path.
        let swapped = Identity {
            device_number: "8:0".into(),
            model: Some("Cruzer".into()),
            serial: Some("S7Y".into()),
            wwn: Some("0x5000".into()),
            bytes: Some(32_000_000_000),
        };
        let mut was = listed.clone();
        was.device_number = "8:0".into();
        assert_eq!(
            unchanged("/dev/sda", &was, Some(&swapped)).unwrap_err(),
            "the disk at /dev/sda changed since the list (serial S7X, now S7Y; WWN none, \
             now 0x5000; model Samsung SSD 990 PRO 2TB, now Cruzer; size 1863.0 GiB, now 29.8 GiB); \
             nothing changed; run the command again to choose"
        );
        // Gone, or no longer a whole disk.
        assert_eq!(
            unchanged("/dev/sda", &listed, None).unwrap_err(),
            "the disk at /dev/sda is gone since the list; nothing changed; \
             run the command again to choose"
        );
        // A disk with no serial is told apart by what else it shows.
        let bare = identity(None);
        assert_eq!(unchanged("/dev/sdb", &bare, Some(&bare)), Ok(()));
        let mut other = bare.clone();
        other.bytes = Some(2_000_398_934_016 - 512);
        other.device_number = "8:16".into();
        assert_eq!(
            unchanged("/dev/sdb", &bare, Some(&other)).unwrap_err(),
            "the disk at /dev/sdb changed since the list (size 2000398934016 bytes, \
             now 2000398933504 bytes; device number 259:0, now 8:16); nothing changed; \
             run the command again to choose"
        );
    }

    #[test]
    fn a_typed_placeholder_is_an_ordinary_path() {
        for line in [
            "wipe /dev/zboot-disk-to-choose",
            "wipe --json /dev/zboot-disk-to-choose",
            "wipe --confirm TOKEN /dev/zboot-disk-to-choose",
            "deploy --empty /dev/zboot-disk-to-choose",
            "restore rpool/ROOT/default /dev/zboot-disk-to-choose",
        ] {
            let cli = Cli::parse_from_args(args(line)).unwrap();
            assert!(!pending(&cli), "{line}");
        }
        // Only the probe marks DISK as one to choose.
        let probed = missing("wipe", true).unwrap();
        assert!(pending(&probed));
        let mut typed = Cli::parse_from_args(args("wipe /dev/zboot-disk-to-choose")).unwrap();
        assert_ne!(typed, probed);
        typed.choose_disk = true;
        assert_eq!(typed, probed);
    }

    #[test]
    fn the_chosen_disk_replaces_the_placeholder() {
        let mut cli = missing("restore rpool/ROOT/default --keep rpool/home", true).unwrap();
        *disk_field(&mut cli.command).unwrap() = "/dev/nvme1n1".into();
        assert!(matches!(
            &cli.command,
            Verb::Restore { source, disk, keep, .. }
                if source == "rpool/ROOT/default" && disk == "/dev/nvme1n1" && keep == &["rpool/home".to_owned()]
        ));
    }
}
