//! Opt-in check of the native provider on disposable GitHub-hosted desktops.
//! Never use the production service name, account or master key.
#![cfg(any(target_os = "macos", target_os = "windows"))]

// Wire keyring-core to the same native store secrets.rs uses on each platform.
use std::sync::Once;
static INIT: Once = Once::new();

fn init_store() {
    INIT.call_once(|| {
        #[cfg(target_os = "macos")]
        let store = apple_native_keyring_store::keychain::Store::new().unwrap();
        #[cfg(target_os = "windows")]
        let store = windows_native_keyring_store::Store::new().unwrap();
        keyring_core::set_default_store(store);
    });
}

use keyring_core::{Entry, Error};
use std::{env, process::Command};

#[test]
#[ignore = "requires a fresh GitHub-hosted desktop"]
fn desktop_keyring() {
    assert_eq!(
        env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted")
    );
    assert_eq!(env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    init_store();
    let child = env::var("AMT_TEST_SLOT").ok();
    let id = child
        .clone()
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let entry = Entry::new("amt-manager-preview", &id).unwrap();
    if child.is_some() {
        assert!(entry.get_password().is_ok_and(|value| value == id));
        return;
    }
    assert!(matches!(entry.get_password(), Err(Error::NoEntry)));
    entry.set_password(&id).unwrap();
    let result = Command::new(env::current_exe().unwrap())
        .args(["--ignored", "--exact", "desktop_keyring"])
        .env("AMT_TEST_SLOT", &id)
        .status();
    entry.delete_credential().unwrap();
    assert!(matches!(entry.get_password(), Err(Error::NoEntry)));
    assert!(result.unwrap().success());
}
