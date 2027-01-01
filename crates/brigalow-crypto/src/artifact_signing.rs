//! Azure Artifact Signing. Microsoft holds the key and issues a new short-lived certificate
//! about once a day, so each signature arrives with the certificate that made it. Callers pin the
//! profile's durable identity (an EKU) and a configured root instead of one certificate.
//! No client secrets, no automatic retry and no fallback to another key.
use crate::{
    azure::{json_body, KeyVault, ManagedIdentity},
    cms::oid,
    Algorithm, Certified, DigestAlgorithm, Error, Key, KeyBackend, Result,
};
use ::cms::{cert::CertificateChoices, content_info::ContentInfo, signed_data::SignedData};
use base64::{engine::general_purpose::STANDARD, Engine};
use brigalow_core::Purpose;
use der::{Decode, Encode};
use rsa::pkcs8::DecodePublicKey;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;
use x509_cert::{
    ext::pkix::{BasicConstraints, ExtendedKeyUsage},
    Certificate,
};

/// Token audience for the signing service.
pub const RESOURCE: &str = "https://codesigning.azure.net";
const API: &str = "api-version=2024-06-15";
const TIMEOUT: Duration = Duration::from_secs(60);
/// Microsoft's arc for Artifact Signing identities. Short values under it only name a trust model.
const IDENTITY_ARC: &str = "1.3.6.1.4.1.311.97.";

pub struct Binding {
    pub id: Uuid,
    pub org: Uuid,
    pub project: Uuid,
    pub purpose: Purpose,
    pub account: String,
    pub profile: String,
}
pub struct ArtifactSigning {
    origin: String,
    identity: ManagedIdentity,
    client: reqwest::blocking::Client,
    records: BTreeMap<Uuid, Binding>,
    disabled: Mutex<BTreeSet<Uuid>>,
}
fn segment(value: &str) -> bool {
    (3..=100).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}
impl ArtifactSigning {
    pub fn new(origin: &str, identity: ManagedIdentity, bindings: Vec<Binding>) -> Result<Self> {
        let url = reqwest::Url::parse(origin).map_err(|_| Error::Backend)?;
        if url.scheme() != "https"
            || !url
                .host_str()
                .and_then(|h| h.strip_suffix(".codesigning.azure.net"))
                .is_some_and(segment)
            || url.port().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(Error::Backend);
        }
        let client = client(true)?;
        Self::with(origin, identity, bindings, client)
    }
    fn with(
        origin: &str,
        identity: ManagedIdentity,
        bindings: Vec<Binding>,
        client: reqwest::blocking::Client,
    ) -> Result<Self> {
        if bindings.is_empty() || bindings.len() > 100 {
            return Err(Error::Backend);
        }
        let (mut records, mut profiles) = (BTreeMap::new(), BTreeSet::new());
        for b in bindings {
            // One profile, one purpose. Sharing a profile would let an ordinary digest request
            // produce the same publisher signature that scanned scripts get.
            if b.id.is_nil()
                || b.org.is_nil()
                || b.project.is_nil()
                || b.purpose == Purpose::Attestation
                || !segment(&b.account)
                || !segment(&b.profile)
                || !profiles.insert((b.account.to_lowercase(), b.profile.to_lowercase()))
                || records.contains_key(&b.id)
            {
                return Err(Error::Backend);
            }
            records.insert(b.id, b);
        }
        Ok(Self {
            origin: origin.trim_end_matches('/').into(),
            identity,
            client,
            records,
            disabled: Mutex::new(BTreeSet::new()),
        })
    }
    fn record(&self, key: &Key) -> Result<&Binding> {
        if self
            .disabled
            .lock()
            .map_err(|_| Error::Backend)?
            .contains(&key.id)
        {
            return Err(Error::Unavailable);
        }
        self.records
            .get(&key.id)
            .filter(|b| b.purpose == key.purpose && key.algorithm == Algorithm::Rsa3072)
            .ok_or(Error::Unavailable)
    }
    fn sign(&self, binding: &Binding, digest: &[u8]) -> Result<Certified> {
        crate::check_digest(DigestAlgorithm::Sha256, digest)?;
        let profile = format!(
            "{}/codesigningaccounts/{}/certificateprofiles/{}",
            self.origin, binding.account, binding.profile
        );
        // Submitted once in each try. After a lost response, an uploaded file waits and is tried again later. Nobody gets the
        // first signature.
        let mut body = json_body(
            self.client
                .post(format!("{profile}:sign?{API}"))
                .bearer_auth(self.identity.token()?.as_str())
                .json(&json!({"signatureAlgorithm":"RS256","digest":STANDARD.encode(digest)}))
                .send()
                .map_err(|_| Error::Backend)?,
        )?;
        let operation: Uuid = body["id"]
            .as_str()
            .and_then(|id| id.parse::<Uuid>().ok())
            .filter(|id| !id.is_nil())
            .ok_or(Error::Backend)?;
        let (started, mut wait) = (Instant::now(), Duration::from_millis(100));
        loop {
            if let Some(id) = body["id"].as_str() {
                if id.parse::<Uuid>().ok() != Some(operation) {
                    return Err(Error::Backend);
                }
            }
            match body["status"].as_str() {
                Some("Succeeded") => return certified(&body["result"], digest),
                Some("NotStarted" | "Running" | "InProgress") if started.elapsed() < TIMEOUT => {}
                _ => return Err(Error::Backend),
            }
            std::thread::sleep(wait);
            wait = (wait * 2).min(Duration::from_secs(2));
            body = json_body(
                self.client
                    .get(format!("{profile}/sign/{operation}?{API}"))
                    .bearer_auth(self.identity.token()?.as_str())
                    .send()
                    .map_err(|_| Error::Backend)?,
            )?;
        }
    }
}
fn client(https_only: bool) -> Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .https_only(https_only)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|_| Error::Backend)
}
/// Accepts a result only if its own certificate verifies the signature over our digest.
fn certified(result: &Value, digest: &[u8]) -> Result<Certified> {
    let decode = |name: &str| {
        STANDARD
            .decode(result[name].as_str().ok_or(Error::Backend)?)
            .map_err(|_| Error::Backend)
    };
    let signature = decode("signature")?;
    let chain = chain(&decode("signingCertificate")?)?;
    let public = leaf_public_key(&chain)?;
    if crate::private_ca::validate_public_key(&public)? != Algorithm::Rsa3072 {
        return Err(Error::Algorithm);
    }
    rsa::PublicKey::from_public_key_der(&public)
        .map_err(|_| Error::Certificate)?
        .pkcs1v15_verify_prehash::<rsa::sha2::Sha256>(digest, &signature)
        .map_err(|_| Error::Backend)?;
    Ok(Certified { signature, chain })
}
/// The service returns a certificates-only PKCS#7, usually as base64 text inside the base64 field.
/// Returns the leaf first, then its issuers, without the self-signed root.
fn chain(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    let der = if bytes.first() == Some(&0x30) {
        bytes.to_vec()
    } else {
        let text: Vec<u8> = bytes
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        STANDARD.decode(text).map_err(|_| Error::Certificate)?
    };
    if der.len() > 131_072 {
        return Err(Error::Certificate);
    }
    let content = ContentInfo::from_der(&der).map_err(|_| Error::Certificate)?;
    if content.content_type != oid("1.2.840.113549.1.7.2") {
        return Err(Error::Certificate);
    }
    let data: SignedData = content
        .content
        .decode_as()
        .map_err(|_| Error::Certificate)?;
    let mut certificates = data
        .certificates
        .ok_or(Error::Certificate)?
        .0
        .into_vec()
        .into_iter()
        .map(|c| match c {
            CertificateChoices::Certificate(c) => Ok(c),
            _ => Err(Error::Certificate),
        })
        .collect::<Result<Vec<Certificate>>>()?;
    if certificates.len() > 10 {
        return Err(Error::Certificate);
    }
    let authority = |c: &Certificate| {
        c.tbs_certificate
            .get::<BasicConstraints>()
            .map(|v| v.is_some_and(|(_, b)| b.ca))
            .map_err(|_| Error::Certificate)
    };
    let mut leaves = vec![];
    for (i, c) in certificates.iter().enumerate() {
        if !authority(c)? {
            leaves.push(i);
        }
    }
    let [leaf] = leaves[..] else {
        return Err(Error::Certificate);
    };
    let mut path = vec![certificates.swap_remove(leaf)];
    while let Some(i) = certificates.iter().position(|c| {
        c.tbs_certificate.subject == path[path.len() - 1].tbs_certificate.issuer
            && c.tbs_certificate.subject != c.tbs_certificate.issuer
    }) {
        path.push(certificates.swap_remove(i));
    }
    path.iter()
        .map(|c| c.to_der().map_err(|_| Error::Certificate))
        .collect()
}
pub fn leaf_public_key(chain: &[Vec<u8>]) -> Result<Vec<u8>> {
    Certificate::from_der(chain.first().ok_or(Error::Certificate)?)
        .map_err(|_| Error::Certificate)?
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|_| Error::Certificate)
}
/// The identity that survives daily renewal: every Artifact Signing EKU in the leaf, sorted.
/// Refuses a leaf that carries only a trust-model marker, which other customers share.
pub fn profile_ekus(chain: &[Vec<u8>]) -> Result<Vec<String>> {
    let leaf = Certificate::from_der(chain.first().ok_or(Error::Certificate)?)
        .map_err(|_| Error::Certificate)?;
    let (_, eku) = leaf
        .tbs_certificate
        .get::<ExtendedKeyUsage>()
        .map_err(|_| Error::Certificate)?
        .ok_or(Error::Certificate)?;
    let found: BTreeSet<String> = eku
        .0
        .iter()
        .map(ToString::to_string)
        .filter(|v| v.starts_with(IDENTITY_ARC))
        .collect();
    if !found
        .iter()
        .any(|v| v[IDENTITY_ARC.len()..].split('.').count() >= 4)
    {
        return Err(Error::Certificate);
    }
    Ok(found.into_iter().collect())
}
/// Certificate currently in use. The digest is of fixed public text, so its signature is worthless.
pub fn current_chain(backend: &dyn KeyBackend, key: &Key) -> Result<Vec<Vec<u8>>> {
    use sha2::Digest;
    let probe = sha2::Sha256::digest(b"Brigalow certificate probe: not a signed artifact");
    Ok(backend.sign_certified(key, &probe)?.chain)
}

/// Key Vault keys plus optional Artifact Signing profiles. Every key belongs to exactly one.
pub struct Azure {
    vault: KeyVault,
    signing: ArtifactSigning,
}
impl Azure {
    pub fn new(vault: KeyVault, signing: ArtifactSigning) -> Result<Self> {
        if signing.records.keys().any(|id| vault.contains(id)) {
            return Err(Error::Backend);
        }
        Ok(Self { vault, signing })
    }
}
impl KeyBackend for Azure {
    fn makes(&self) -> &'static [Algorithm] {
        &[]
    }
    /// Local signing keeps working when the remote region is down, so only the vault counts here.
    fn healthy(&self) -> bool {
        self.vault.healthy()
    }
    fn off_where_kept(&self) -> std::collections::BTreeSet<Uuid> {
        self.vault.off_where_kept()
    }
    fn generate(&self, algorithm: Algorithm, purpose: Purpose) -> Result<Key> {
        self.vault.generate(algorithm, purpose)
    }
    fn remote_key(&self, id: Uuid, org: Uuid, project: Uuid) -> Result<Key> {
        let Some(b) = self.signing.records.get(&id) else {
            return self.vault.remote_key(id, org, project);
        };
        if b.org != org || b.project != project {
            return Err(Error::Unavailable);
        }
        Ok(Key {
            id,
            algorithm: Algorithm::Rsa3072,
            purpose: b.purpose,
        })
    }
    // The vault does not know managed keys, so code that expects a fixed key fails closed.
    fn public_key(&self, key: &Key) -> Result<Vec<u8>> {
        self.vault.public_key(key)
    }
    fn sign_digest(&self, key: &Key, algorithm: DigestAlgorithm, digest: &[u8]) -> Result<Vec<u8>> {
        self.vault.sign_digest(key, algorithm, digest)
    }
    fn managed(&self, key: &Key) -> bool {
        self.signing.records.contains_key(&key.id)
    }
    fn sign_certified(&self, key: &Key, digest: &[u8]) -> Result<Certified> {
        self.signing.sign(self.signing.record(key)?, digest)
    }
    fn stays_on(&self, key: &Key) -> Option<String> {
        if self.managed(key) {
            return Some("Brigalow stopped using this certificate profile, but isn\u{2019}t allowed to change it. Someone who manages the Artifact Signing account can take away Brigalow\u{2019}s role on it there.".into());
        }
        self.vault.stays_on(key)
    }
    fn disable(&self, key: &Key) -> Result<()> {
        if !self.managed(key) {
            return self.vault.disable(key);
        }
        self.signing
            .records
            .get(&key.id)
            .filter(|b| b.purpose == key.purpose && key.algorithm == Algorithm::Rsa3072)
            .ok_or(Error::Unavailable)?;
        self.signing
            .disabled
            .lock()
            .map_err(|_| Error::Backend)?
            .insert(key.id);
        Ok(())
    }
    fn is_lab(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn identity(url: &str) -> ManagedIdentity {
        ManagedIdentity::new(url, "h".into(), Uuid::from_u128(1), RESOURCE).unwrap()
    }
    fn binding(id: u128, profile: &str, purpose: Purpose) -> Binding {
        Binding {
            id: Uuid::from_u128(id),
            org: Uuid::from_u128(8),
            project: Uuid::from_u128(9),
            purpose,
            account: "account".into(),
            profile: profile.into(),
        }
    }
    #[test]
    fn tokens_go_only_to_the_signing_service_and_profiles_are_never_shared() {
        let make = |url: &str, bindings| {
            ArtifactSigning::new(url, identity("http://localhost:1/token"), bindings).is_ok()
        };
        let one = || vec![binding(1, "scripts", Purpose::Intake)];
        assert!(make("https://jpe.codesigning.azure.net/", one()));
        for bad in [
            "http://jpe.codesigning.azure.net/",
            "https://codesigning.azure.net.example.com/",
            "https://a.b.codesigning.azure.net/",
            "https://jpe.codesigning.azure.net:8443/",
            "https://jpe.codesigning.azure.net/path",
        ] {
            assert!(!make(bad, one()), "{bad}");
        }
        let good = "https://jpe.codesigning.azure.net/";
        assert!(!make(good, vec![]));
        assert!(!make(
            good,
            vec![binding(1, "scripts", Purpose::Attestation)]
        ));
        assert!(!make(good, vec![binding(1, "../other", Purpose::Intake)]));
        assert!(!make(
            good,
            vec![
                binding(1, "scripts", Purpose::Intake),
                binding(2, "Scripts", Purpose::Test)
            ]
        ));
        assert!(make(
            good,
            vec![
                binding(1, "scripts", Purpose::Intake),
                binding(2, "files", Purpose::Test)
            ]
        ));
    }

    #[cfg(feature = "integration")]
    mod service {
        use super::*;
        use crate::software::Software;
        use std::{
            io::{Read, Write},
            path::Path,
            process::Command,
            sync::Arc,
        };
        const OPERATION: &str = "3f0d9a52-0f0b-4a51-9d6b-1b8a7c0c2a11";

        fn openssl(dir: &Path, args: &str) {
            let out = Command::new("openssl")
                .current_dir(dir)
                .args(args.split(' '))
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        /// Answers the identity endpoint and the signing API from `reply(path, body)`.
        fn serve(reply: impl Fn(&str, &str) -> Value + Send + 'static) -> String {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let mut stream = stream.unwrap();
                    let (mut data, mut buffer) = (vec![], [0u8; 4096]);
                    let (head, body) = loop {
                        let n = stream.read(&mut buffer).unwrap();
                        data.extend_from_slice(&buffer[..n]);
                        let text = String::from_utf8_lossy(&data).to_string();
                        if let Some((head, body)) = text.split_once("\r\n\r\n") {
                            let length = head
                                .lines()
                                .find_map(|l| {
                                    l.to_lowercase()
                                        .strip_prefix("content-length: ")
                                        .map(|v| v.parse::<usize>().unwrap())
                                })
                                .unwrap_or(0);
                            if body.len() >= length {
                                break (head.to_string(), body.to_string());
                            }
                        }
                        assert!(n > 0);
                    };
                    let path = head.split(' ').nth(1).unwrap();
                    let answer = if path.starts_with("/token") {
                        json!({"access_token":"signing-token","expires_on":"99999999999"})
                    } else {
                        assert!(head
                            .to_lowercase()
                            .contains("authorization: bearer signing-token"));
                        reply(path, &body)
                    }
                    .to_string();
                    write!(stream, "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}", answer.len()).unwrap();
                }
            });
            origin
        }
        fn signing(origin: &str) -> ArtifactSigning {
            ArtifactSigning::with(
                origin,
                identity(&format!("{origin}/token")),
                vec![binding(1, "scripts", Purpose::Intake)],
                client(false).unwrap(),
            )
            .unwrap()
        }
        // Microsoft's intermediates have no EKU extension at all.
        fn issuers_may_omit_the_usage_list_but_not_exclude_code_signing(dir: &Path, p7b: &[u8]) {
            use crate::certificates::validate_chain;
            use brigalow_core::TrustTier;
            openssl(dir, "x509 -in root.pem -outform DER -out root.der");
            let root = [std::fs::read(dir.join("root.der")).unwrap()];
            // Read each time, because a certificate made after this second isn't valid in it yet.
            let now = || {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
            };
            let mut path = chain(p7b).unwrap();
            let public = leaf_public_key(&path).unwrap();
            assert_eq!(
                validate_chain(&public, &path, &root, now()).unwrap(),
                TrustTier::Private
            );
            for (usage, allowed) in [("codeSigning", true), ("serverAuth", false)] {
                std::fs::write(
                    dir.join("eku.ext"),
                    format!("basicConstraints=critical,CA:TRUE\nextendedKeyUsage={usage}\n"),
                )
                .unwrap();
                openssl(dir, "x509 -req -in mid.csr -CA root.pem -CAkey root.key -set_serial 4 -days 2 -extfile eku.ext -outform DER -out eku.der");
                path[1] = std::fs::read(dir.join("eku.der")).unwrap();
                assert_eq!(
                    validate_chain(&public, &path, &root, now()).is_ok(),
                    allowed,
                    "{usage}"
                );
            }
        }
        #[test]
        fn signs_once_polls_and_accepts_only_a_signature_that_matches_its_certificate() {
            let temp = tempfile::tempdir().unwrap();
            let dir = temp.path();
            let software = Arc::new(Software::new(true).unwrap());
            let key = software
                .generate(Algorithm::Rsa3072, Purpose::Intake)
                .unwrap();
            let other = software
                .generate(Algorithm::Rsa3072, Purpose::Intake)
                .unwrap();
            std::fs::write(
                dir.join("leaf.csr"),
                crate::certificates::csr(software.as_ref(), &key, "CN=Test profile").unwrap(),
            )
            .unwrap();
            std::fs::write(dir.join("ca.ext"), "basicConstraints=critical,CA:TRUE\n").unwrap();
            std::fs::write(dir.join("leaf.ext"), "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=codeSigning,1.3.6.1.4.1.311.97.1.3.1,1.3.6.1.4.1.311.97.1.3.1.11.22.33\n").unwrap();
            openssl(dir, "req -x509 -newkey rsa:3072 -nodes -keyout root.key -out root.pem -days 2 -subj /CN=Root");
            openssl(
                dir,
                "req -newkey rsa:3072 -nodes -keyout mid.key -out mid.csr -subj /CN=Middle",
            );
            openssl(dir, "x509 -req -in mid.csr -CA root.pem -CAkey root.key -set_serial 2 -days 2 -extfile ca.ext -out mid.pem");
            openssl(dir, "x509 -req -in leaf.csr -CA mid.pem -CAkey mid.key -set_serial 3 -days 2 -extfile leaf.ext -out leaf.pem");
            openssl(dir, "crl2pkcs7 -nocrl -certfile root.pem -certfile mid.pem -certfile leaf.pem -outform DER -out chain.p7b");
            openssl(dir, "x509 -in leaf.pem -outform DER -out leaf.der");
            let p7b = std::fs::read(dir.join("chain.p7b")).unwrap();
            let leaf = std::fs::read(dir.join("leaf.der")).unwrap();
            issuers_may_omit_the_usage_list_but_not_exclude_code_signing(dir, &p7b);

            let managed = Key {
                id: Uuid::from_u128(1),
                algorithm: Algorithm::Rsa3072,
                purpose: Purpose::Intake,
            };
            // (key that really signs, final status, should succeed)
            for (signer, status, expected) in [
                (key.clone(), "Succeeded", true),
                (other, "Succeeded", false),
                (key.clone(), "Failed", false),
                (key, "Surprise", false),
            ] {
                let posts = Arc::new(Mutex::new((0, vec![])));
                let (seen, backend, p7b) = (posts.clone(), software.clone(), p7b.clone());
                let origin = serve(move |path, body| {
                    let mut seen = seen.lock().unwrap();
                    if path == "/codesigningaccounts/account/certificateprofiles/scripts:sign?api-version=2024-06-15" {
                        let body: Value = serde_json::from_str(body).unwrap();
                        assert_eq!(body["signatureAlgorithm"], "RS256");
                        seen.0 += 1;
                        seen.1 = STANDARD.decode(body["digest"].as_str().unwrap()).unwrap();
                        return json!({"id":OPERATION,"status":"InProgress"});
                    }
                    assert_eq!(path, format!("/codesigningaccounts/account/certificateprofiles/scripts/sign/{OPERATION}?api-version=2024-06-15"));
                    let signature = backend
                        .sign_digest(&signer, DigestAlgorithm::Sha256, &seen.1)
                        .unwrap();
                    json!({"id":OPERATION,"status":status,"result":{
                        "signature":STANDARD.encode(signature),
                        "signingCertificate":STANDARD.encode(STANDARD.encode(&p7b))
                    }})
                });
                let service = signing(&origin);
                let result = service.sign(service.record(&managed).unwrap(), &[7; 32]);
                assert_eq!(result.is_ok(), expected, "{status}");
                assert_eq!(posts.lock().unwrap().0, 1, "submitted exactly once");
                if let Ok(result) = result {
                    assert_eq!(result.chain.len(), 2, "leaf and issuer, no root");
                    assert_eq!(result.chain[0], leaf);
                    assert_eq!(
                        profile_ekus(&result.chain).unwrap(),
                        [
                            "1.3.6.1.4.1.311.97.1.3.1",
                            "1.3.6.1.4.1.311.97.1.3.1.11.22.33"
                        ]
                    );
                    // An issuer has no profile identity to pin.
                    assert!(profile_ekus(&result.chain[1..]).is_err());
                }
            }
            let service = signing("http://127.0.0.1:1");
            service.disabled.lock().unwrap().insert(managed.id);
            assert!(service.record(&managed).is_err());
        }
    }
}
