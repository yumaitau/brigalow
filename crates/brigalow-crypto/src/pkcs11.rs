mod connection;

use crate::*;
use connection::{
    after_login, said, Connection, Failure, Fault, Hardware, Login, Look, Opened, Try,
};
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    error::{Error as Pkcs11Error, RvError},
    mechanism::Mechanism,
    object::{Attribute, AttributeType, ObjectClass, ObjectHandle},
    session::{Session, SessionState, UserType},
    slot::Slot,
    types::AuthPin,
};
use der::{
    asn1::{ObjectIdentifier, OctetString},
    Decode,
};
use rsa::{pkcs8::EncodePublicKey, BoxedUint, PublicKey};
use std::{path::Path, result::Result as Either, sync::Arc};
pub struct Hsm {
    connection: Arc<Connection<Token>>,
}
/// What it takes to find the token and log in, at the start and after the connection was lost.
struct Token {
    library: Pkcs11,
    label: String,
    pin: AuthPin,
}
impl Token {
    fn start(&self) -> cryptoki::error::Result<()> {
        self.library
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
    }
    /// By its label each time, because a slot's number can change. Two with the same label are as bad as none.
    fn slot(&self) -> Either<Slot, String> {
        let slots = self.library.get_slots_with_token().map_err(|e| said(&e))?;
        let matching: Vec<_> = slots
            .into_iter()
            .filter(|slot| {
                self.library
                    .get_token_info(*slot)
                    .is_ok_and(|i| i.label() == self.label)
            })
            .collect();
        match matching[..] {
            [slot] => Ok(slot),
            [] => Err("no token has the right label".into()),
            _ => Err("more than one token has the right label".into()),
        }
    }
}
fn logged_in(session: &Session) -> bool {
    session
        .get_session_info()
        .is_ok_and(|info| info.session_state() == SessionState::RwUser)
}
impl Hardware for Token {
    type Session = Session;
    fn connect(&self, how: Try) -> Either<Opened<Session>, Failure> {
        if how == Try::Library {
            // The standard allows this only while nothing else uses the library. The lock sees to that. Ending it fails if
            // it isn't running, and starting it fails if it still is. Neither matters if a session opens afterwards.
            let _ = self.library.clone().finalize();
            match self.start() {
                Ok(()) | Err(Pkcs11Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
                Err(e) => return Err(Failure::Away(said(&e))),
            }
        }
        let slot = self.slot().map_err(Failure::Away)?;
        if how != Try::First {
            // Somebody else has been using wrong PINs, and ours may be one by now.
            let info = self.library.get_token_info(slot);
            if info.is_ok_and(|i| i.user_pin_locked() || i.user_pin_final_try()) {
                return Err(Failure::Pin(
                    "the account is locked, or has one try left".into(),
                ));
            }
        }
        let session = self
            .library
            .open_rw_session(slot)
            .map_err(|e| Failure::Away(said(&e)))?;
        let Err(error) = session.login(UserType::User, Some(&self.pin)) else {
            return Ok(Opened {
                session,
                pin_accepted: true,
            });
        };
        match after_login(&error) {
            Login::Already if how != Try::First && logged_in(&session) => Ok(Opened {
                session,
                pin_accepted: false,
            }),
            Login::Already | Login::Away => Err(Failure::Away(said(&error))),
            Login::Unclear => Err(Failure::Unclear(said(&error))),
            Login::Stop => Err(Failure::Pin(said(&error))),
        }
    }
    fn answers(&self, session: &Session) -> bool {
        // Nothing has this ID. The HSM still has to look.
        let nothing = Attribute::Id(Uuid::new_v4().as_bytes().to_vec());
        logged_in(session) && session.find_objects(&[nothing]).is_ok()
    }
    fn look(&self, session: &Session) -> Look {
        match session.get_session_info() {
            Ok(info) if info.session_state() != SessionState::RwUser => {
                Look::Gone("not logged in any more".into())
            }
            Ok(info) if info.device_error() == 0 => Look::Fine,
            Err(e @ Pkcs11Error::Pkcs11(..)) => Look::Gone(said(&e)),
            _ => Look::Faulty,
        }
    }
}
impl Hsm {
    /// Never initialise/reset an operator token here. Select its exact label and log in.
    pub fn open(module: &Path, label: &str, pin: String) -> Result<Self> {
        if label.is_empty() {
            return Err(Error::Backend);
        }
        let token = Token {
            library: Pkcs11::new(module).map_err(|_| Error::Backend)?,
            label: label.into(),
            pin: AuthPin::new(pin.into()),
        };
        token.start().map_err(|_| Error::Backend)?;
        Ok(Self {
            connection: Connection::open(token)?,
        })
    }
    fn find(session: &Session, key: &Key, class: ObjectClass) -> Either<ObjectHandle, Fault> {
        let objects = session.find_objects(&[
            Attribute::Id(key.id.as_bytes().to_vec()),
            Attribute::Class(class),
        ])?;
        match objects[..] {
            [object] => Ok(object),
            // A session that isn't logged in any more sees no private keys, and that isn't an error.
            [] => Err(Fault::Unclear(
                "the key wasn't there".into(),
                Error::Unavailable,
            )),
            _ => Err(Error::Unavailable.into()),
        }
    }
    pub fn protections(&self, key: &Key) -> Result<(bool, bool)> {
        self.connection.repeat(|s| {
            let object = Self::find(s, key, ObjectClass::PRIVATE_KEY)?;
            let attributes = s.get_attributes(
                object,
                &[AttributeType::Sensitive, AttributeType::Extractable],
            )?;
            Ok((
                attributes.contains(&Attribute::Sensitive(true)),
                !attributes.contains(&Attribute::Extractable(false)),
            ))
        })
    }
    fn public_key_in(s: &Session, key: &Key) -> Either<Vec<u8>, Fault> {
        let object = Self::find(s, key, ObjectClass::PUBLIC_KEY)?;
        match key.algorithm {
            Algorithm::Rsa3072 => {
                let a = s.get_attributes(
                    object,
                    &[AttributeType::Modulus, AttributeType::PublicExponent],
                )?;
                let n = a
                    .iter()
                    .find_map(|a| {
                        if let Attribute::Modulus(v) = a {
                            Some(v)
                        } else {
                            None
                        }
                    })
                    .ok_or(Error::Backend)?;
                let e = a
                    .iter()
                    .find_map(|a| {
                        if let Attribute::PublicExponent(v) = a {
                            Some(v)
                        } else {
                            None
                        }
                    })
                    .ok_or(Error::Backend)?;
                if n.is_empty() || n.len() > 1024 || e.is_empty() || e.len() > 64 {
                    return Err(Error::Backend.into());
                }
                let n_bits = u32::try_from(n.len().checked_mul(8).ok_or(Error::Backend)?)
                    .map_err(|_| Error::Backend)?;
                let e_bits = u32::try_from(e.len().checked_mul(8).ok_or(Error::Backend)?)
                    .map_err(|_| Error::Backend)?;
                let rsa = PublicKey::new(
                    BoxedUint::from_be_slice(n, n_bits).map_err(|_| Error::Backend)?,
                    BoxedUint::from_be_slice(e, e_bits).map_err(|_| Error::Backend)?,
                )
                .map_err(|_| Error::Backend)?;
                use rsa::traits::PublicKeyParts;
                if rsa.n().bit_width() != 3072 {
                    return Err(Error::Algorithm.into());
                }
                Ok(rsa
                    .to_public_key_der()
                    .map_err(|_| Error::Backend)?
                    .as_bytes()
                    .to_vec())
            }
            Algorithm::P256 => {
                let a = s.get_attributes(object, &[AttributeType::EcPoint])?;
                let point = a
                    .iter()
                    .find_map(|a| {
                        if let Attribute::EcPoint(v) = a {
                            Some(v)
                        } else {
                            None
                        }
                    })
                    .ok_or(Error::Backend)?;
                let point = OctetString::from_der(point).map_err(|_| Error::Backend)?;
                let public = p256::PublicKey::from_sec1_bytes(point.as_bytes())
                    .map_err(|_| Error::Backend)?
                    .to_public_key_der()
                    .map_err(|_| Error::Backend)?;
                Ok(public.as_bytes().to_vec())
            }
            Algorithm::Ed25519 => Err(Error::Algorithm.into()),
        }
    }
}
impl KeyBackend for Hsm {
    fn healthy(&self) -> bool {
        // A stuck vendor call can occupy at most one health worker; never queue on the lock.
        self.connection.healthy()
    }

    fn generate(&self, algorithm: Algorithm, purpose: Purpose) -> Result<Key> {
        if algorithm == Algorithm::Ed25519 {
            return Err(Error::Algorithm);
        }
        let key = Key {
            id: Uuid::new_v4(),
            algorithm,
            purpose,
        };
        let mut public = vec![
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::Verify(true),
            Attribute::Id(key.id.as_bytes().to_vec()),
        ];
        let private = vec![
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sign(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Id(key.id.as_bytes().to_vec()),
        ];
        let mechanism = match algorithm {
            Algorithm::Rsa3072 => {
                public.push(Attribute::ModulusBits(3072.into()));
                public.push(Attribute::PublicExponent(vec![1, 0, 1]));
                Mechanism::RsaPkcsKeyPairGen
            }
            Algorithm::P256 => {
                public.push(Attribute::EcParams(
                    ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7")
                        .to_der()
                        .map_err(|_| Error::Backend)?,
                ));
                Mechanism::EccKeyPairGen
            }
            Algorithm::Ed25519 => return Err(Error::Algorithm),
        };
        // Asking first finds out whether the session works. Making a key isn't repeated: a lost answer can leave a pair in the
        // HSM that Brigalow doesn't know, and a second try would leave another.
        let unused = [Attribute::Id(key.id.as_bytes().to_vec())];
        self.connection.once(
            |s| Ok(s.find_objects(&unused)?),
            |s, _| {
                let (public, private) = s.generate_key_pair(&mechanism, &public, &private)?;
                let attributes = s.get_attributes(
                    private,
                    &[AttributeType::Sensitive, AttributeType::Extractable],
                )?;
                if !attributes.contains(&Attribute::Sensitive(true))
                    || !attributes.contains(&Attribute::Extractable(false))
                {
                    let _ = s.destroy_object(private);
                    let _ = s.destroy_object(public);
                    return Err(Error::Backend.into());
                }
                Ok(())
            },
        )?;
        Ok(key)
    }
    fn public_key(&self, key: &Key) -> Result<Vec<u8>> {
        self.connection.repeat(|s| Self::public_key_in(s, key))
    }
    /// The public key can be read for as long as it's there. Turning a key off, or taking it away, only touches the private one.
    fn public_key_if_on(&self, key: &Key) -> Result<Vec<u8>> {
        self.connection.repeat(|s| {
            let object = Self::find(s, key, ObjectClass::PRIVATE_KEY)?;
            let attributes = s.get_attributes(object, &[AttributeType::Sign])?;
            if attributes.contains(&Attribute::Sign(false)) {
                return Err(Error::Backend.into());
            }
            Self::public_key_in(s, key)
        })
    }
    /// The HSM is asked for a signature once. If the connection is lost after that, it may have made one that never arrived.
    /// Asking again here would hide that from the queue, which knows whether the request may be signed again: an upload keeps
    /// its one place in a release window and is signed later, and a build's request fails, so the build sends a new one that
    /// needs its own place.
    fn sign_digest(&self, key: &Key, hash: DigestAlgorithm, digest: &[u8]) -> Result<Vec<u8>> {
        check_digest(hash, digest)?;
        if !hash.suits(key.algorithm) {
            return Err(Error::Algorithm);
        }
        let info = digest_info(hash, digest)?;
        self.connection.once(
            // The public key too, so nothing that could be lost is left to read once there's a signature.
            |s| {
                let object = Self::find(s, key, ObjectClass::PRIVATE_KEY)?;
                Ok((object, Self::public_key_in(s, key)?))
            },
            |s, (object, public)| {
                let signature = match key.algorithm {
                    Algorithm::Rsa3072 => s.sign(&Mechanism::RsaPkcs, object, &info)?,
                    Algorithm::P256 => {
                        let raw = s.sign(&Mechanism::Ecdsa, object, digest)?;
                        p256::ecdsa::Signature::from_slice(&raw)
                            .map_err(|_| Error::Backend)?
                            .to_der()
                            .as_bytes()
                            .to_vec()
                    }
                    Algorithm::Ed25519 => return Err(Error::Algorithm.into()),
                };
                // Self-verify before returning so a faulty HSM signature (e.g. RSA CRT fault) never leaves the boundary.
                crate::audit::verify_digest(key.algorithm, hash, &public, digest, &signature)
                    .map_err(|_| Error::Backend)?;
                Ok(signature)
            },
        )
    }
    fn disable(&self, key: &Key) -> Result<()> {
        // Turning a key off twice leaves it off.
        self.connection.repeat(|s| {
            let object = Self::find(s, key, ObjectClass::PRIVATE_KEY)?;
            s.update_attributes(object, &[Attribute::Sign(false)])?;
            let attributes = s.get_attributes(object, &[AttributeType::Sign])?;
            if !attributes.contains(&Attribute::Sign(false)) {
                return Err(Error::Backend.into());
            }
            Ok(())
        })
    }
    fn is_lab(&self) -> bool {
        false
    }
}
