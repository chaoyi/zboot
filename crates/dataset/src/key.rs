//! Private, bounded staging for every key source: explicit stdin, the
//! configured pass entry, and the root half's terminal prompt.

use anyhow::{Context, Result, ensure};
use std::{
    io::{self, Read},
    ops::Deref,
    path::Path,
    process::{Command, Stdio},
    ptr::NonNull,
};
use zeroize::Zeroize;

/// The zfs-tools library writes a key to `zfs load-key` in one pipe write.
const LIMIT: usize = 4096;
const CAPACITY: usize = LIMIT + 1;

pub struct KeyBytes {
    mapping: NonNull<u8>,
    length: usize,
}

#[allow(unsafe_code)]
impl KeyBytes {
    fn allocate() -> Result<Self> {
        // SAFETY: request a fresh private, anonymous, zero-initialized mapping.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                CAPACITY,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return Err(io::Error::last_os_error()).context("allocating key buffer");
        }
        let mut buffer = Self {
            mapping: NonNull::new(p.cast()).context("null key mapping")?,
            length: 0,
        };
        // SAFETY: these calls cover only this live page-aligned mapping.
        let protected = unsafe {
            libc::madvise(p, CAPACITY, libc::MADV_DONTDUMP) == 0
                && libc::madvise(p, CAPACITY, libc::MADV_DONTFORK) == 0
                && libc::mlock(p, CAPACITY) == 0
        };
        ensure!(protected, "could not protect dataset key memory");
        buffer.length = CAPACITY;
        Ok(buffer)
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: this value exclusively owns CAPACITY initialized bytes.
        unsafe { std::slice::from_raw_parts_mut(self.mapping.as_ptr(), self.length) }
    }

    pub fn read(reader: impl Read) -> Result<Self> {
        Self::allocate()?.fill(reader)
    }

    /// Read standard input through its own descriptor, never through the
    /// standard library's buffer, which would keep a copy outside this
    /// protected mapping.
    pub fn from_stdin() -> Result<Self> {
        use std::os::fd::AsFd;
        let fd = std::io::stdin().as_fd().try_clone_to_owned()?;
        Self::read(std::fs::File::from(fd))
    }

    fn fill(mut self, mut reader: impl Read) -> Result<Self> {
        let mut size = 0;
        while size < CAPACITY {
            match reader.read(&mut self.bytes_mut()[size..]) {
                Ok(0) => break,
                Ok(n) => size += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => anyhow::bail!("could not read the complete dataset key"),
            }
        }
        ensure!(
            (1..=LIMIT).contains(&size),
            "empty or oversized dataset key"
        );
        self.length = size;
        Ok(self)
    }

    /// Ask on the caller's terminal, without echo, before any writer lock is
    /// taken. systemd-ask-password restores the terminal on interruption.
    pub fn from_prompt(binary: &Path, root: &str) -> Result<Self> {
        let buffer = Self::allocate()?;
        let mut cmd = Command::new(binary);
        cmd.args(["--timeout=0", "--emoji=no", "--echo=no"])
            .arg(format!("--id=dataset:{root}"))
            .arg(format!("Enter passphrase for '{root}':"))
            .env_clear()
            .env("LC_ALL", "C")
            .stdin(Stdio::inherit())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child =
            zfs_tools::engine::native::Announced::withheld(&mut cmd, "passphrase prompt")
                .spawn()
                .context("starting the passphrase prompt")?;
        let bytes = buffer.fill(child.stdout.take().context("missing prompt pipe")?);
        if bytes.is_err() {
            let _ = child.kill();
        }
        let status = child.wait().context("waiting for the passphrase prompt")?;
        ensure!(status.success(), "no passphrase was entered");
        bytes
    }

    /// A raw key is exactly 32 bytes; a hex key or passphrase has a nonempty
    /// first line.
    pub fn check(&self, format: &str) -> Result<()> {
        if format == "raw" {
            ensure!(self.len() == 32, "a raw dataset key must be 32 bytes");
        } else {
            let line = self.split(|b| *b == b'\n').next().unwrap_or_default();
            ensure!(
                !line.strip_suffix(b"\r").unwrap_or(line).is_empty(),
                "empty dataset key"
            );
        }
        Ok(())
    }

    pub fn from_pass(binary: &Path, entry: &str) -> Result<Self> {
        let buffer = Self::allocate()?;
        let mut cmd = Command::new(binary);
        // pass and gpg say why a decryption failed (no secret key, a
        // cancelled pinentry, a missing entry) on stderr. It goes straight to
        // ours, never into an error or anything else dataset keeps. pass is a
        // Bash script: an inherited xtrace (SHELLOPTS, or BASH_ENV running
        // `set -x`) would trace the decrypted key onto that stderr.
        cmd.args(["show", entry])
            .env_remove("SHELLOPTS")
            .env_remove("BASH_ENV")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = zfs_tools::engine::native::Announced::withheld(&mut cmd, "pass")
            .spawn()
            .context("starting pass for a dataset key")?;
        let bytes = buffer.fill(child.stdout.take().context("missing pass pipe")?);
        if bytes.is_err() {
            let _ = child.kill();
        }
        let status = child.wait().context("waiting for pass")?;
        // A refused key (too long, say) killed pass: report that, not its exit.
        let bytes = bytes?;
        ensure!(
            status.success(),
            "pass did not return a complete dataset key; its own message, if any, is above"
        );
        Ok(bytes)
    }
}

#[allow(unsafe_code)]
impl Deref for KeyBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        // SAFETY: the mapping stays valid and initialized for this borrow.
        unsafe { std::slice::from_raw_parts(self.mapping.as_ptr(), self.length) }
    }
}

#[allow(unsafe_code)]
impl Drop for KeyBytes {
    fn drop(&mut self) {
        self.bytes_mut().zeroize();
        // SAFETY: this uniquely owned mapping is being released exactly once.
        unsafe {
            libc::munmap(self.mapping.as_ptr().cast(), CAPACITY);
        }
    }
}
