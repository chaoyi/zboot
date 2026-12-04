//! Named holds on declared encrypted dataset trees. `dataset` runs as the
//! declared owner: it selects trees, reads pass-backed keys and reports
//! status. Its root half, `dataset-root`, keeps the custody receipts and
//! performs every storage change through the zfs-tools library.

pub mod census;
pub mod config;
pub mod custody;
pub mod image;
pub mod key;
pub mod observe;
pub mod root;
pub mod storage;
