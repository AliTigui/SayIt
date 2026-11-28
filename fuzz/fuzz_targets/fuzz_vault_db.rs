#![no_main]

use std::fs;
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};

use libfuzzer_sys::fuzz_target;
use p2p_storage::Vault;

static ITERATION: AtomicU64 = AtomicU64::new(0);

fuzz_target!(|data: &[u8]| {
    // A fresh short-lived directory keeps each arbitrary SQLite image isolated.
    // The fixed password is a harness input, not a vault secret.
    let sequence = ITERATION.fetch_add(1, Ordering::Relaxed);
    let directory =
        std::env::temp_dir().join(format!("p2p-vault-fuzz-{}-{sequence}", process::id()));
    let _ = fs::remove_dir_all(&directory);
    let vault = Vault::open(&directory).expect("fuzz vault directory opens");
    fs::write(vault.database_path(), data).expect("fuzz database image is written");
    let _ = vault.unlock("fuzz-password");
    drop(vault);
    let _ = fs::remove_dir_all(&directory);
});
