//! A reviewed boot loader: one standalone zboot UKI, carrying real file
//! evidence, and the one a root ships at [`SHIPPED`].
use crate::esp::{FileIdentity, LoaderOwner};
use rustix::fs::{Mode, OFlags, ResolveFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

/// Where a root ships zboot's loader (the package's `zboot.efi`).
pub const SHIPPED: &str = "usr/lib/zboot/zboot.efi";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EfiFile {
    pub efi: PathBuf,
    pub sha256: String,
    pub bytes: u64,
}

fn refuse(message: impl ToString) -> io::Error {
    io::Error::other(message.to_string())
}
pub(crate) fn stable(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    (
        a.dev(),
        a.ino(),
        a.len(),
        a.mtime(),
        a.mtime_nsec(),
        a.ctime(),
        a.ctime_nsec(),
    ) == (
        b.dev(),
        b.ino(),
        b.len(),
        b.mtime(),
        b.mtime_nsec(),
        b.ctime(),
        b.ctime_nsec(),
    )
}
pub(crate) fn hash(file: &mut File) -> std::io::Result<(String, u64)> {
    let before = file.metadata()?;
    if !before.is_file() {
        return Err(refuse("artifact hash requires a regular file"));
    }
    file.seek(SeekFrom::Start(0))?;
    let mut h = Sha256::new();
    let mut count = 0_u64;
    let mut buffer = vec![0; 1024 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        count += n as u64;
        h.update(&buffer[..n]);
    }
    if count != before.len() || !stable(&before, &file.metadata()?) {
        return Err(refuse("artifact changed while hashing"));
    }
    file.seek(SeekFrom::Start(0))?;
    Ok((format!("{:x}", h.finalize()), count))
}
pub(crate) fn header(file: &mut File, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
    file.seek(SeekFrom::Start(offset))?;
    let mut b = vec![0; len];
    file.read_exact(&mut b)?;
    Ok(b)
}
fn u16le(b: &[u8]) -> u16 {
    u16::from_le_bytes(b[..2].try_into().unwrap())
}
fn u32le(b: &[u8]) -> u32 {
    u32::from_le_bytes(b[..4].try_into().unwrap())
}
pub(crate) fn sections(file: &mut File) -> std::io::Result<BTreeMap<String, (u64, u64)>> {
    let size = file.metadata()?.len();
    let dos = header(file, 0, 64)?;
    if &dos[..2] != b"MZ" {
        return Err(refuse("EFI artifact lacks a DOS/PE header"));
    }
    let offset = u32le(&dos[60..]) as u64;
    if offset > 1024 * 1024 {
        return Err(refuse("EFI header offset exceeds supported bound"));
    }
    let pe = header(file, offset, 24)?;
    let count = u16le(&pe[6..]) as u64;
    let optional = u16le(&pe[20..]) as u64;
    if &pe[..4] != b"PE\0\0"
        || u16le(&pe[4..]) != 0x8664
        || !(1..=96).contains(&count)
        || !(70..=4096).contains(&optional)
    {
        return Err(refuse(
            "EFI artifact is not a supported x86-64 PE application",
        ));
    }
    let opt = header(file, offset + 24, optional as usize)?;
    if u16le(&opt) != 0x20b || u16le(&opt[68..]) != 10 {
        return Err(refuse(
            "EFI artifact has an unsupported optional header/subsystem",
        ));
    }
    let headers_end = offset + 24 + optional + 40 * count;
    let table = header(file, offset + 24 + optional, (40 * count) as usize)?;
    let mut result = BTreeMap::new();
    let mut ranges = Vec::new();
    for entry in table.as_chunks::<40>().0 {
        let name = std::str::from_utf8(&entry[..8])
            .map_err(refuse)?
            .trim_end_matches('\0')
            .to_owned();
        let virtual_size = u32le(&entry[8..]) as u64;
        let raw_size = u32le(&entry[16..]) as u64;
        let start = u32le(&entry[20..]) as u64;
        if raw_size == 0 {
            continue;
        }
        if start < headers_end
            || virtual_size > raw_size
            || start.checked_add(raw_size).is_none_or(|end| end > size)
            || ranges
                .iter()
                .any(|(a, b)| start < *b && *a < start + raw_size)
        {
            return Err(refuse("EFI section range is invalid or overlaps"));
        }
        ranges.push((start, start + raw_size));
        if result.insert(name, (start, virtual_size)).is_some() {
            return Err(refuse("duplicate EFI section name"));
        }
    }
    Ok(result)
}
fn open_file(path: &Path) -> io::Result<File> {
    Ok(File::from(rustix::fs::openat2(
        rustix::fs::CWD,
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
        rustix::fs::ResolveFlags::NO_SYMLINKS | rustix::fs::ResolveFlags::NO_MAGICLINKS,
    )?))
}
impl EfiFile {
    pub fn inspect(path: &Path) -> io::Result<Self> {
        let path = std::fs::canonicalize(path).map_err(crate::output::naming("UKI", path))?;
        let mut file = open_file(&path).map_err(crate::output::naming("UKI", &path))?;
        Self::read(&path, &mut file)
    }
    fn read(path: &Path, file: &mut File) -> io::Result<Self> {
        let before = file.metadata()?;
        if !before.is_file() || before.len() == 0 || before.len() > 1024 * 1024 * 1024 {
            return Err(refuse(
                "--efi needs a nonempty regular UKI no larger than 1 GiB",
            ));
        }
        let sections = sections(file)?;
        for name in [".linux", ".initrd", ".osrel", ".cmdline"] {
            if sections.get(name).is_none_or(|(_, bytes)| *bytes == 0) {
                return Err(refuse(format!("--efi UKI lacks a nonempty {name} section")));
            }
        }
        if crate::esp::loader_owner(file)? != LoaderOwner::Zboot {
            return Err(refuse("--efi needs a zboot UKI (ID=zboot)"));
        }
        file.seek(SeekFrom::Start(0))?;
        let (sha256, bytes) = hash(file)?;
        let after = file.metadata()?;
        if (
            before.dev(),
            before.ino(),
            before.len(),
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec(),
        ) != (
            after.dev(),
            after.ino(),
            after.len(),
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec(),
        ) || bytes != after.len()
        {
            return Err(refuse("EFI file changed while it was inspected"));
        }
        Ok(Self {
            efi: path.to_path_buf(),
            sha256,
            bytes,
        })
    }
    /// The reviewed file, opened again without following a symlink and
    /// checked unchanged, at its start.
    pub fn open(&self) -> io::Result<File> {
        self.validate()?;
        let mut file = open_file(&self.efi)?;
        if Self::read(&self.efi, &mut file)? != *self {
            return Err(refuse("EFI file changed since review"));
        }
        file.seek(SeekFrom::Start(0))?;
        Ok(file)
    }
    pub(crate) fn validate(&self) -> io::Result<()> {
        if !self.efi.is_absolute()
            || self.efi.components().any(|part| {
                matches!(
                    part,
                    std::path::Component::CurDir | std::path::Component::ParentDir
                )
            })
            || self.bytes == 0
            || self.bytes > 1024 * 1024 * 1024
            || self.sha256.len() != 64
            || !self
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(refuse("invalid standalone EFI evidence"));
        }
        Ok(())
    }
    pub fn revalidate(&self) -> io::Result<()> {
        self.open().map(drop)
    }
    pub fn identity(&self) -> io::Result<FileIdentity> {
        self.validate()?;
        Ok(FileIdentity {
            sha256: self.sha256.clone(),
            bytes: self.bytes,
        })
    }
}

/// The zboot UKI `root` ships at [`SHIPPED`], opened beneath `root` with no
/// symlink step and checked as `--efi` is: the open file, at its start, and
/// its identity.
pub(crate) fn shipped(root: &File) -> io::Result<(File, FileIdentity)> {
    let fd = crate::openat2_scoped(
        root,
        SHIPPED,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )
    .map_err(|error| match error {
        rustix::io::Errno::NOENT => refuse(format!(
            "/{SHIPPED} is missing: the source ships no zboot loader"
        )),
        error => refuse(format!("/{SHIPPED}: {error}")),
    })?;
    let mut file = File::from(fd);
    let efi = EfiFile::read(&Path::new("/").join(SHIPPED), &mut file)
        .map_err(|error| refuse(format!("/{SHIPPED}: {error}")))?;
    file.seek(SeekFrom::Start(0))?;
    Ok((file, efi.identity()?))
}

/// Where a booted loader's RAM copy lives, named by its SHA-256.
const BOOTED_COPIES: &str = "/run/zboot/loader";

/// The loader the zboot UKI was booted from, and the copy of it in RAM that
/// `deploy DISK --empty` installs when given no `--efi`. The copy is named by
/// its SHA-256, so a preview and its confirmation name the same file exactly
/// when they found the same bytes, and the token binds it as any `--efi`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Booted {
    /// The ESP the firmware loaded it from (LoaderDevicePartUUID, set by this
    /// boot).
    pub esp: String,
    pub partition_uuid: String,
    /// The file on that ESP, as systemd-stub recorded it (LoaderImageIdentifier).
    pub image: String,
    /// The RAM copy, checked as `--efi` is.
    pub copy: EfiFile,
}

/// Find the loader this UKI was booted from, check it is a zboot UKI, and copy
/// it into RAM. The copy is made before any plan, so a deploy that erases the
/// loader's own ESP still installs it. Refused, naming `--efi FILE`, when the
/// boot recorded no ESP or file (a network boot, or a boot manager that
/// loaded the UKI and named itself) or the file is not a zboot UKI.
pub(crate) fn booted() -> io::Result<Booted> {
    let ((image, relative), uuid) = this_boot_loader(
        crate::remote_access::loader_image()?,
        crate::remote_access::loader_partuuid()?,
    )?;
    let target = crate::remote_access::esp_by_partuuid(&uuid)?;
    let esp = target.partition.path.clone();
    let partition_uuid = target.partition.partition_uuid.clone().unwrap_or_default();
    let shown = zfs_tools::engine::escape_display;
    let give = |reason: String| refuse(format!("{reason}; give --efi FILE"));
    let copy = crate::esp::mounted(&target, false, |root| {
        copy_booted(root, &relative, Path::new(BOOTED_COPIES))
    })
    .map_err(|error| {
        give(format!(
            "the loader this boot came from, {} on ESP {}, cannot be installed: {}",
            shown(&image),
            shown(&esp),
            shown(&error.to_string())
        ))
    })?;
    Ok(Booted {
        esp,
        partition_uuid,
        image,
        copy,
    })
}

/// The file and the ESP's PARTUUID systemd-stub recorded for this boot
/// ([`crate::remote_access::loader_image`] and
/// [`crate::remote_access::loader_partuuid`], both this boot's own: a
/// LoaderDevicePartUUID left from an earlier boot may name another ESP).
/// Refused, naming `--efi FILE`, when either is missing.
fn this_boot_loader(
    image: Option<(String, String)>,
    partuuid: Option<String>,
) -> io::Result<((String, String), String)> {
    let give = |reason: &str| refuse(format!("{reason}; give --efi FILE"));
    let image = image.ok_or_else(|| {
        give("this boot recorded no loader file (LoaderImageIdentifier) to install")
    })?;
    let partuuid = partuuid.ok_or_else(|| {
        give(
            "this boot recorded no loader ESP (LoaderDevicePartUUID is absent or left \
             from an earlier boot)",
        )
    })?;
    Ok((image, partuuid))
}

/// Copy `relative` beneath the mounted ESP `root` into `copies` as
/// `SHA256.efi`, after checking the source as `--efi` is. The copy must hash
/// to what the check read.
fn copy_booted(root: &Path, relative: &str, copies: &Path) -> io::Result<EfiFile> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let root = crate::remote_access::open_directory(root)?;
    let mut source = File::from(
        crate::openat2_scoped(
            &root,
            relative,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )
        .map_err(io::Error::from)?,
    );
    let checked = EfiFile::read(&Path::new("/").join(relative), &mut source)?;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(copies)?;
    let partial = copies.join(format!(
        ".{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let copied = (|| {
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&partial)?;
        source.seek(SeekFrom::Start(0))?;
        let mut digest = Sha256::new();
        let mut buffer = vec![0; 1024 * 1024];
        let mut count = 0_u64;
        loop {
            let n = source.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            digest.update(&buffer[..n]);
            out.write_all(&buffer[..n])?;
            count += n as u64;
        }
        if format!("{:x}", digest.finalize()) != checked.sha256 || count != checked.bytes {
            return Err(refuse("the loader changed while it was copied"));
        }
        let path = copies.join(format!("{}.efi", checked.sha256));
        std::fs::rename(&partial, &path)?;
        Ok(path)
    })();
    let path = copied.inspect_err(|_| {
        let _ = std::fs::remove_file(&partial);
    })?;
    let copy = EfiFile::inspect(&path)?;
    if (copy.sha256.as_str(), copy.bytes) != (checked.sha256.as_str(), checked.bytes) {
        return Err(refuse("the loader's RAM copy differs from the loader"));
    }
    Ok(copy)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    #[test]
    fn the_booted_loader_needs_this_boots_file_and_esp() {
        let image = || {
            Some((
                "\\EFI\\BOOT\\BOOTX64.EFI".to_owned(),
                "EFI/BOOT/BOOTX64.EFI".to_owned(),
            ))
        };
        let uuid = || Some("12345678-1234-1234-1234-123456789abc".to_owned());
        assert_eq!(
            this_boot_loader(image(), uuid()).unwrap(),
            (image().unwrap(), uuid().unwrap())
        );
        let message = |image, uuid| this_boot_loader(image, uuid).unwrap_err().to_string();
        assert_eq!(
            message(None, uuid()),
            "this boot recorded no loader file (LoaderImageIdentifier) to install; give --efi FILE"
        );
        // No LoaderDevicePartUUID set by this boot, as when only one left
        // from an earlier boot exists: the file's ESP is not guessed.
        assert_eq!(
            message(image(), None),
            "this boot recorded no loader ESP (LoaderDevicePartUUID is absent or left \
             from an earlier boot); give --efi FILE"
        );
    }

    #[test]
    fn a_booted_loader_is_checked_then_copied_by_its_digest() {
        let scratch = crate::factory::tests::Scratch::new();
        let esp = scratch.0.join("esp");
        let copies = scratch.0.join("copies");
        std::fs::create_dir_all(esp.join("EFI/BOOT")).unwrap();
        uki(&esp.join("EFI/BOOT/BOOTX64.EFI"));
        let copy = copy_booted(&esp, "EFI/BOOT/BOOTX64.EFI", &copies).unwrap();
        let source = EfiFile::inspect(&esp.join("EFI/BOOT/BOOTX64.EFI")).unwrap();
        assert_eq!((&copy.sha256, copy.bytes), (&source.sha256, source.bytes));
        assert_eq!(copy.efi, copies.join(format!("{}.efi", source.sha256)));
        // Copying the same bytes again names the same file; nothing else is left.
        assert_eq!(
            copy_booted(&esp, "EFI/BOOT/BOOTX64.EFI", &copies).unwrap(),
            copy
        );
        assert_eq!(std::fs::read_dir(&copies).unwrap().count(), 1);

        // Not a zboot UKI: refused, and nothing is copied.
        std::fs::write(esp.join("EFI/BOOT/other.efi"), b"MZ plain").unwrap();
        assert!(copy_booted(&esp, "EFI/BOOT/other.efi", &copies).is_err());
        // A symlink on the ESP is not followed.
        std::os::unix::fs::symlink("BOOTX64.EFI", esp.join("EFI/BOOT/link.efi")).unwrap();
        assert!(copy_booted(&esp, "EFI/BOOT/link.efi", &copies).is_err());
        assert!(copy_booted(&esp, "EFI/BOOT/absent.efi", &copies).is_err());
        assert_eq!(std::fs::read_dir(&copies).unwrap().count(), 1);
    }
    #[test]
    fn a_missing_uki_is_named() {
        let error = EfiFile::inspect(Path::new("/nonexistent/zboot-test.efi")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(
            error
                .to_string()
                .starts_with("UKI /nonexistent/zboot-test.efi: "),
            "{error}"
        );
    }
    /// Minimal x86-64 UKI with all four reviewed nonempty sections.
    pub(crate) fn uki(path: &Path) {
        let parts: [(&[u8; 8], &[u8]); 4] = [
            (b".linux\0\0", b"kernel"),
            (b".initrd\0", b"initrd"),
            (b".osrel\0\0", b"ID=zboot\n"),
            (b".cmdline", b"zboot.recovery=1"),
        ];
        let mut bytes = vec![0; 5 * 512];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60..64].copy_from_slice(&128u32.to_le_bytes());
        bytes[128..132].copy_from_slice(b"PE\0\0");
        bytes[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[134..136].copy_from_slice(&4u16.to_le_bytes());
        bytes[148..150].copy_from_slice(&240u16.to_le_bytes());
        bytes[152..154].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes[220..222].copy_from_slice(&10u16.to_le_bytes());
        // Four table entries end after byte 512; payload starts at 1024.
        bytes.resize(6 * 512, 0);
        for (index, (name, data)) in parts.into_iter().enumerate() {
            let table = 392 + index * 40;
            let start = 1024 + index * 512;
            bytes[table..table + 8].copy_from_slice(name);
            bytes[table + 8..table + 12].copy_from_slice(&(data.len() as u32).to_le_bytes());
            bytes[table + 16..table + 20].copy_from_slice(&512u32.to_le_bytes());
            bytes[table + 20..table + 24].copy_from_slice(&(start as u32).to_le_bytes());
            bytes[start..start + data.len()].copy_from_slice(data);
        }
        std::fs::write(path, bytes).unwrap();
    }
    #[test]
    fn a_standalone_uki_needs_no_manifest_and_rejects_changed_bytes() {
        let root = crate::factory::tests::Scratch::new();
        let path = root.0.join("standalone.efi");
        uki(&path);
        let loader = EfiFile::inspect(&path).unwrap();
        loader.open().unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[1024] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(
            loader
                .open()
                .unwrap_err()
                .to_string()
                .contains("changed since review")
        );
    }
    #[test]
    fn reviewed_efi_open_follows_no_replacement_symlink() {
        use std::os::unix::fs::symlink;
        let root = crate::factory::tests::Scratch::new();
        let path = root.0.join("standalone.efi");
        uki(&path);
        let loader = EfiFile::inspect(&path).unwrap();
        std::fs::rename(&path, root.0.join("other.efi")).unwrap();
        symlink("other.efi", &path).unwrap();
        assert!(loader.open().is_err());
    }
    #[test]
    fn a_loader_symlink_out_of_the_snapshot_is_refused() {
        use std::os::unix::fs::symlink;
        let scratch = crate::factory::tests::Scratch::new();
        let root = scratch.0.join("root");
        std::fs::create_dir_all(root.join("usr/lib/zboot")).unwrap();
        let outside = scratch.0.join("outside.efi");
        uki(&outside);
        let open = || shipped(&File::open(&root).unwrap());
        assert!(
            open()
                .unwrap_err()
                .to_string()
                .contains("ships no zboot loader")
        );
        // A link to a zboot UKI outside the root, as a file or a directory.
        symlink(&outside, root.join(SHIPPED)).unwrap();
        assert!(open().is_err());
        std::fs::remove_file(root.join(SHIPPED)).unwrap();
        std::fs::remove_dir(root.join("usr/lib/zboot")).unwrap();
        std::fs::create_dir(scratch.0.join("lib")).unwrap();
        uki(&scratch.0.join("lib/zboot.efi"));
        symlink(scratch.0.join("lib"), root.join("usr/lib/zboot")).unwrap();
        assert!(open().is_err());
        // The file itself is admitted with the identity `--efi` would bind.
        std::fs::remove_file(root.join("usr/lib/zboot")).unwrap();
        std::fs::create_dir(root.join("usr/lib/zboot")).unwrap();
        uki(&root.join(SHIPPED));
        let (_, identity) = open().unwrap();
        assert_eq!(
            identity,
            EfiFile::inspect(&root.join(SHIPPED))
                .unwrap()
                .identity()
                .unwrap()
        );
    }
    #[test]
    fn a_plain_efi_application_or_foreign_uki_is_not_a_zboot_loader() {
        let root = crate::factory::tests::Scratch::new();
        let path = root.0.join("foreign.efi");
        uki(&path);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[2048..2057].copy_from_slice(b"ID=other\n");
        std::fs::write(&path, &bytes).unwrap();
        assert!(
            EfiFile::inspect(&path)
                .unwrap_err()
                .to_string()
                .contains("zboot UKI")
        );
        bytes[392..400].copy_from_slice(b".other\0\0");
        std::fs::write(&path, bytes).unwrap();
        assert!(
            EfiFile::inspect(&path)
                .unwrap_err()
                .to_string()
                .contains(".linux")
        );
    }
}
