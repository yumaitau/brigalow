//! AT-AZS-01: a service that replaces its certificate for every signature, like Azure Artifact
//! Signing, is pinned to one profile identity and one root.
use super::*;
use brigalow_core::{
    keys::{DigestAlgorithm, KeyRecord},
    policy::{RequestState, SignRequest},
    Purpose,
};
use brigalow_crypto::{certificates, software::Software, Algorithm, Certified, Key, KeyBackend};
use std::{path::PathBuf, process::Command, sync::Mutex};

const PROFILE: &str = "1.3.6.1.4.1.311.97.1.3.1.11.22.33";
/// The profile for uploads. Every other one signs by hash.
const UPLOADS: Uuid = Uuid::from_u128(0x0a25_0001);
const ANOTHER_CUSTOMER: &str = "1.3.6.1.4.1.311.97.1.3.1.44.55.66";

struct Issuer {
    profile: &'static str,
    ca: PathBuf,
    ca_key: PathBuf,
    serial: u32,
}
struct Rotating {
    software: Software,
    keys: [Key; 2],
    issuer: Mutex<Issuer>,
}
type Outcome<T> = brigalow_crypto::Result<T>;
impl KeyBackend for Rotating {
    fn healthy(&self) -> bool {
        true
    }
    fn generate(&self, _: Algorithm, _: Purpose) -> Outcome<Key> {
        Err(brigalow_crypto::Error::Unavailable)
    }
    fn remote_key(&self, id: Uuid, _: Uuid, _: Uuid) -> Outcome<Key> {
        Ok(Key {
            id,
            algorithm: Algorithm::Rsa3072,
            purpose: match id {
                UPLOADS => Purpose::Intake,
                _ => Purpose::Test,
            },
        })
    }
    fn public_key(&self, _: &Key) -> Outcome<Vec<u8>> {
        Err(brigalow_crypto::Error::Unavailable)
    }
    fn sign_digest(&self, _: &Key, _: DigestAlgorithm, _: &[u8]) -> Outcome<Vec<u8>> {
        Err(brigalow_crypto::Error::Unavailable)
    }
    fn managed(&self, _: &Key) -> bool {
        true
    }
    fn sign_certified(&self, _: &Key, digest: &[u8]) -> Outcome<Certified> {
        let mut issuer = self.issuer.lock().unwrap();
        issuer.serial += 1;
        let key = &self.keys[issuer.serial as usize % 2];
        let temp = tempfile::tempdir().unwrap();
        let csr = certificates::csr(&self.software, key, "CN=Managed profile")?;
        std::fs::write(temp.path().join("csr"), csr).unwrap();
        std::fs::write(
            temp.path().join("ext"),
            format!("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning,{}\n", issuer.profile),
        )
        .unwrap();
        let out = Command::new("openssl")
            .current_dir(temp.path())
            .args("x509 -req -in csr -days 3 -extfile ext -outform DER -out leaf.der".split(' '))
            .args(["-set_serial", &(1000 + issuer.serial).to_string()])
            .arg("-CA")
            .arg(&issuer.ca)
            .arg("-CAkey")
            .arg(&issuer.ca_key)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(Certified {
            signature: self
                .software
                .sign_digest(key, DigestAlgorithm::Sha256, digest)?,
            chain: vec![std::fs::read(temp.path().join("leaf.der")).unwrap()],
        })
    }
    fn disable(&self, _: &Key) -> Outcome<()> {
        Ok(())
    }
    fn is_lab(&self) -> bool {
        true
    }
}
async fn sign(
    f: &Fixture,
    who: &(String, String),
    project: Uuid,
    policy: &Value,
    format: &str,
    digest: &[u8],
) -> SignRequest {
    let (org, id) = (f.orgs[0], Uuid::new_v4());
    let (status, _, _) = json_as(f, &format!("/v1/orgs/{org}/projects/{project}/sign-requests"), who, json!({"request_id":id,"policy":policy,"digest_alg":"sha256","digest":digest,"artifact_name":"notes.txt","format":format})).await;
    assert!(
        matches!(status.as_u16(), 201 | 202 | 502),
        "unexpected {status}"
    );
    for _ in 0..200 {
        let request = f
            .store
            .whole(org, brigalow_store::Why::Tests)
            .sign_request(id)
            .await
            .unwrap()
            .unwrap();
        if matches!(request.state, RequestState::Signed | RequestState::Failed) {
            return request;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("request did not settle");
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_azs_01_replaced_certificates_are_pinned_to_one_profile_and_root() {
    let mut f = fixture().await;
    let (org, project) = (f.orgs[0], f.objects[0][0]);
    let secrets = PathBuf::from(std::env::var("BRIGALOW_TEST_SECRETS").unwrap());
    let temp = tempfile::tempdir().unwrap();
    assert!(Command::new("openssl")
        .current_dir(temp.path())
        .args("req -x509 -newkey rsa:3072 -nodes -keyout other.key -out other.crt -days 1 -subj /CN=Other".split(' '))
        .output()
        .unwrap()
        .status
        .success());
    let backend = tokio::task::spawn_blocking({
        let secrets = secrets.clone();
        move || {
            let software = Software::new(true).unwrap();
            let keys = [(); 2].map(|_| {
                software
                    .generate(Algorithm::Rsa3072, Purpose::Test)
                    .unwrap()
            });
            Arc::new(Rotating {
                software,
                keys,
                issuer: Mutex::new(Issuer {
                    profile: PROFILE,
                    ca: secrets.join("ca.crt"),
                    ca_key: secrets.join("ca.key"),
                    serial: 0,
                }),
            })
        }
    })
    .await
    .unwrap();
    f.keys.backend = backend.clone();
    f.router = application(AppState {
        intake: None,
        portal: Default::default(),
        workers: Default::default(),
        rate_limit: ROOMY,
        gates: Default::default(),
        notifications: Default::default(),
        tsa: Some(f.tsa.clone()),
        keys: Some(f.keys.clone()),
        store: f.store.clone(),
        mode: Mode::Lab,
        identity: Some(f.identity.clone()),
    });
    let custodian = role_session(&f, "managed-custodian", vec![Role::KeyCustodian]).await;
    let admin = role_session(&f, "managed-admin", vec![Role::OrgAdmin]).await;
    let submitter = role_session(&f, "managed-submitter", vec![Role::Submitter]).await;

    let id = Uuid::new_v4();
    let created = json_as(
        &f,
        &format!("/v1/orgs/{org}/projects/{project}/keys"),
        &custodian,
        json!({"remote_key":id,"algorithm":"rsa3072","purpose":"test","offline":false}),
    )
    .await;
    assert_eq!(created.0, 201, "{}", created.2);
    let path = format!("/v1/orgs/{org}/keys/{id}");
    let step = |name: &'static str, body: Value| {
        let (f, path, custodian) = (&f, &path, &custodian);
        async move { json_as(f, &format!("{path}/{name}"), custodian, body).await }
    };
    // The certificate comes from the service, never from the caller.
    assert_eq!(step("certificate", json!({"chain":[[1]]})).await.0, 400);
    // A root the operator did not configure is refused at registration.
    let trusted = {
        let mut issuer = backend.issuer.lock().unwrap();
        let trusted = (issuer.ca.clone(), issuer.ca_key.clone());
        issuer.ca = temp.path().join("other.crt");
        issuer.ca_key = temp.path().join("other.key");
        trusted
    };
    assert_eq!(step("certificate", json!({})).await.0, 422);
    {
        let mut issuer = backend.issuer.lock().unwrap();
        (issuer.ca, issuer.ca_key) = trusted.clone();
    }
    let certified = step("certificate", json!({})).await;
    assert_eq!(certified.0, 200, "{}", certified.2);
    let record: KeyRecord = serde_json::from_str(&certified.2).unwrap();
    assert_eq!(record.profile_ekus, [PROFILE]);
    // Activation checks the live profile again.
    backend.issuer.lock().unwrap().profile = ANOTHER_CUSTOMER;
    assert_eq!(step("activate", json!({})).await.0, 409);
    backend.issuer.lock().unwrap().profile = PROFILE;
    assert_eq!(step("activate", json!({})).await.0, 200);

    let policy = json_as(&f, &format!("/v1/orgs/{org}/projects/{project}/policies"), &admin, json!({"name":"managed","key":id,"purpose":"test","claims":{},"algorithms":["rsa3072"],"timestamp":"required"})).await;
    assert_eq!(policy.0, 201, "{}", policy.2);
    let policy = serde_json::from_str::<Value>(&policy.2).unwrap()["id"].clone();
    // Microsoft's service is only asked for SHA-256. The same policy without another hash is fine.
    let keys = format!("/v1/orgs/{org}/projects/{project}/keys");
    let key =
        json!({"remote_key":UPLOADS,"algorithm":"rsa3072","purpose":"intake","offline":false});
    assert_eq!(json_as(&f, &keys, &custodian, key).await.0, 201);
    for name in ["certificate", "activate"] {
        let path = format!("/v1/orgs/{org}/keys/{UPLOADS}/{name}");
        assert_eq!(json_as(&f, &path, &custodian, json!({})).await.0, 200);
    }
    for (digest, status) in [("sha384", 422), ("sha256", 201)] {
        let body = json!({"name":"managed-uploads","key":UPLOADS,"purpose":"intake","claims":{},"algorithms":["rsa3072"],"timestamp":"required","digest":digest});
        let policies = format!("/v1/orgs/{org}/projects/{project}/policies");
        let made = json_as(&f, &policies, &admin, body).await;
        assert_eq!(made.0, status, "{digest} {}", made.2);
    }
    let content = b"signed by a managed profile";
    let digest = {
        use sha2::Digest;
        sha2::Sha256::digest(content).to_vec()
    };

    let mut leaves = vec![record.chain[0].clone()];
    for format in ["cms", "cms", "raw"] {
        let request = sign(&f, &submitter, project, &policy, format, &digest).await;
        assert_eq!(request.state, RequestState::Signed, "{:?}", request.failure);
        assert!(request.timestamp.is_some());
        let key = request.key.unwrap();
        // The request keeps the certificate that made this signature, not the registered one.
        assert!(!leaves.contains(&key.chain[0]));
        leaves.push(key.chain[0].clone());
        if format == "cms" {
            std::fs::write(temp.path().join("content"), content).unwrap();
            std::fs::write(temp.path().join("cms"), request.output.unwrap()).unwrap();
            let out = Command::new("openssl").current_dir(temp.path())
                .args("cms -verify -binary -inform DER -in cms -content content -purpose any -out out -CAfile".split(' '))
                .arg(&trusted.0).output().unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    // Another customer's profile under the same root, and our profile under another root.
    backend.issuer.lock().unwrap().profile = ANOTHER_CUSTOMER;
    let request = sign(&f, &submitter, project, &policy, "raw", &digest).await;
    assert_eq!(request.state, RequestState::Failed);
    assert!(request.output.is_none());
    {
        let mut issuer = backend.issuer.lock().unwrap();
        issuer.profile = PROFILE;
        issuer.ca = temp.path().join("other.crt");
        issuer.ca_key = temp.path().join("other.key");
    }
    let request = sign(&f, &submitter, project, &policy, "cms", &digest).await;
    assert_eq!(request.state, RequestState::Failed);
    assert!(request.output.is_none());
    f.store.close().await;
    f.admin.close().await;
}
