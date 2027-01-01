//! AT-KEY-12 with SoftHSM. It spoils the connection through a second handle on the same library, which shares everything with
//! the first: sessions, logins, and whether the library is running. It has its own token, because it changes the PIN, and its
//! own program, because it ends the library.
#![cfg(feature = "pkcs11-tests")]
use brigalow_core::Purpose;
use brigalow_crypto::{
    audit::verify_message, pkcs11::Hsm, Algorithm, DigestAlgorithm, Error, Key, KeyBackend,
};
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    slot::Slot,
    types::AuthPin,
};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    time::{Duration, Instant},
};

const FILE: &[u8] = b"a file that somebody wants signed";
const TOKEN: &str = "brigalow-reconnect";
/// Longer than Brigalow waits between two tries.
const NEXT_TRY: Duration = Duration::from_secs(6);

fn start(library: &Pkcs11) {
    library
        .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .unwrap();
}
fn slot(library: &Pkcs11) -> Slot {
    let slots = library.get_slots_with_token().unwrap();
    let ours = |s: &Slot| library.get_token_info(*s).unwrap().label() == TOKEN;
    slots.into_iter().find(ours).unwrap()
}
fn change_pin(library: &Pkcs11, old: &str, new: &str) {
    let pin = |p: &str| AuthPin::new(p.to_string().into());
    let session = library.open_rw_session(slot(library)).unwrap();
    session.set_pin(&pin(old), &pin(new)).unwrap();
}
fn sign(hsm: &Hsm, key: &Key) -> Result<Vec<u8>, Error> {
    hsm.sign_digest(key, DigestAlgorithm::Sha256, &Sha256::digest(FILE))
}

#[test]
fn at_key_12_signing_carries_on_after_the_connection_was_lost() {
    let pin = std::env::var("BRIGALOW_TEST_HSM_PIN").unwrap();
    let module = std::env::var("BRIGALOW_TEST_HSM_MODULE").unwrap();
    let module = Path::new(&module);
    // First, because the library is unloaded when nobody has it, and then it isn't running either.
    let other = Pkcs11::new(module).unwrap();
    assert!(Hsm::open(module, "no such token", pin.clone()).is_err());
    other.clone().finalize().unwrap();
    let hsm = Hsm::open(module, TOKEN, pin.clone()).unwrap();
    let key = hsm.generate(Algorithm::P256, Purpose::Test).unwrap();
    let public = hsm.public_key(&key).unwrap();
    let good =
        |signature: &[u8]| verify_message(Algorithm::P256, &public, FILE, signature).unwrap();
    good(&sign(&hsm, &key).unwrap());
    assert!(hsm.healthy());

    // Every session is gone, as after a restart of the HSM. Signing works all the same.
    other.clone().finalize().unwrap();
    start(&other);
    good(&sign(&hsm, &key).unwrap());
    assert!(hsm.healthy());

    // The session is there, but it's logged out. A private key then looks as if it doesn't exist.
    std::thread::sleep(NEXT_TRY);
    let session = other.open_rw_session(slot(&other)).unwrap();
    session.logout().unwrap();
    drop(session);
    good(&sign(&hsm, &key).unwrap());

    // Nobody signs anything now. The health check says so at once, and is enough to connect again.
    std::thread::sleep(NEXT_TRY);
    other.clone().finalize().unwrap();
    start(&other);
    let asked = Instant::now();
    assert!(!hsm.healthy());
    assert!(asked.elapsed() < Duration::from_secs(1));
    while !hsm.healthy() {
        assert!(asked.elapsed() < Duration::from_secs(30), "no recovery");
        std::thread::sleep(Duration::from_millis(100));
    }
    good(&sign(&hsm, &key).unwrap());

    // The library itself has stopped. A new session isn't enough, so the try after that starts it.
    std::thread::sleep(NEXT_TRY);
    other.clone().finalize().unwrap();
    assert!(matches!(sign(&hsm, &key), Err(Error::Backend)));
    std::thread::sleep(NEXT_TRY);
    good(&sign(&hsm, &key).unwrap());

    // A missing key isn't a lost connection.
    let missing = Key {
        id: uuid::Uuid::new_v4(),
        ..key.clone()
    };
    assert!(matches!(sign(&hsm, &missing), Err(Error::Unavailable)));
    assert!(hsm.healthy());

    // Somebody changed the PIN. The token notes that a wrong one was tried.
    std::thread::sleep(NEXT_TRY);
    let changed = format!("{pin}0");
    change_pin(&other, &pin, &changed);
    other.clone().finalize().unwrap();
    start(&other);
    let wrong_tried = || {
        let info = other.get_token_info(slot(&other)).unwrap();
        info.user_pin_count_low()
    };
    assert!(!wrong_tried());
    assert!(matches!(sign(&hsm, &key), Err(Error::Backend)));
    assert!(wrong_tried());
    // The old PIN is right again, so one more login would work and clear that. There isn't one.
    change_pin(&other, &changed, &pin);
    assert!(!wrong_tried());
    std::thread::sleep(NEXT_TRY);
    for _ in 0..5 {
        assert!(matches!(sign(&hsm, &key), Err(Error::Backend)));
        assert!(!hsm.healthy());
    }
    std::thread::sleep(Duration::from_secs(1));
    assert!(!hsm.healthy());

    // A restart of the server is what helps.
    drop(hsm);
    other.finalize().unwrap();
    let hsm = Hsm::open(module, TOKEN, pin).unwrap();
    good(&sign(&hsm, &key).unwrap());
}
