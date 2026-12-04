//! A raw recursive image of one declared tree, for a backup. The root half
//! observes the tree against its declaration, captures a fresh snapshot of
//! every member through the zfs-tools library under the writer lock, and
//! writes `zfs send --raw -R` of it to its standard output. It mounts
//! nothing and takes no hold, so a mount unit's claim and the receipts that
//! an open or close weighs do not bear on it. No key is read
//! or loaded and no hold changes: the image is the same ciphertext ZFS
//! keeps, whether the tree is open or closed.

use crate::{config::Tree, custody::Storage};
use anyhow::{Result, ensure};
use std::time::{SystemTime, UNIX_EPOCH};

/// The snapshot name an image takes now, `image-YYYYMMDDTHHMMSSZ`.
pub fn snapshot_name(now: SystemTime) -> Result<String> {
    let seconds = now.duration_since(UNIX_EPOCH)?.as_secs();
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // Howard Hinnant's civil_from_days, for days since 1970-01-01.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    Ok(format!(
        "image-{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    ))
}

/// Capture `ROOT@NAME` on every member and send it raw and recursive to
/// standard output. The writer lock covers only the capture, so a slow
/// reader of the stream never holds off another writer. After the send,
/// every member's `@NAME` must be the snapshot captured, by its guid:
/// anything else fails the image, and the caller must not keep what it read.
/// Mounts and keys may change meanwhile; the stream is the same ciphertext.
pub fn image(storage: &mut dyn Storage, tree: &Tree, label: &str, name: &str) -> Result<String> {
    storage.lock(&format!("dataset image {label}"))?;
    let captured = (|| {
        // Observation refuses a tree that differs from its declaration:
        // an undeclared mountable member, another encryption root, a
        // volume, or a declared read-only member without readonly=on.
        let view = storage.observe(tree)?;
        let points = storage.capture(tree, &view, name)?;
        ensure!(
            points.keys().eq(view.ids.keys()),
            "the capture of {name} does not cover every member of {}",
            tree.root
        );
        Ok(points)
    })();
    storage.unlock();
    let points = captured?;
    let snapshot = format!("{}@{name}", tree.root);
    eprintln!("dataset: {label}: sending {snapshot} (kept)");
    storage.send(&snapshot)?;
    ensure!(
        storage.points(tree, name)? == points,
        "{} changed during the send; the stream is not an image of {snapshot}",
        tree.root
    );
    Ok(snapshot)
}
