//! Smoke check of Windows' passkey provider registration query (skipped where the API is missing).
#![allow(clippy::unwrap_used)]

use passw0rd_win::plugin;

#[test]
fn state_of_an_unregistered_provider() {
    if !plugin::available() {
        return;
    }
    // A random class ID nobody registered.
    assert_eq!(
        plugin::state(0x5f0c_31f6_8e1d_4b8f_a0f3_9f2e_42b1_c7d9).unwrap(),
        None
    );
}
