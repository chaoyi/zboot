//! Private, bounded staging shared by explicit stdin and the configured pass source.

use anyhow::{Context, Result, ensure};
use std::{
    io::{self, Read},
    ops::Deref,
    path::Path,
    process::{Command, Stdio},
    ptr::NonNull,
};
use zeroize::Zeroize;

const LIMIT: usize = 64 * 1024;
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

    pub fn from_pass(binary: &Path, entry: &str) -> Result<Self> {
        let buffer = Self::allocate()?;
        let mut cmd = Command::new(binary);
        cmd.args(["show", entry])
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = zfs_tools::engine::native::Announced::withheld(&mut cmd, "pass")
            .spawn()
            .context("starting pass for a dataset key")?;
        let bytes = buffer.fill(child.stdout.take().context("missing pass pipe")?);
        if bytes.is_err() {
            let _ = child.kill();
        }
        let status = child.wait().context("waiting for pass")?;
        ensure!(
            status.success(),
            "pass did not return a complete dataset key"
        );
        bytes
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
