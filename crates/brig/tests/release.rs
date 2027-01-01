//! AT-OPS-07: a release's list of files, signed by Brigalow's own code with a throwaway key, and checked with the exact
//! commands that docs/assurance/releases.md gives to whoever gets it.
use brigalow_core::Purpose;
use brigalow_crypto::{certificates, cms, software::Software, Algorithm, Key, KeyBackend};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

const GUIDE: &str = include_str!("../../../docs/assurance/releases.md");

fn openssl(dir: &Path, words: &[&str]) {
    let out = Command::new("openssl")
        .current_dir(dir)
        .args(words)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "openssl {words:?}: {said}");
}

/// The commands in the guide, in order: who signed it, the files, and the first again with brig.
fn commands() -> Vec<&'static str> {
    let part = GUIDE.split("### Check a signed version").nth(1).unwrap();
    let blocks = part.split("```bash\n").skip(1);
    blocks.map(|b| b.split("```").next().unwrap()).collect()
}

/// Runs them as somebody would, with nothing set that they don't have.
fn run(dir: &Path, script: &str, trusted: Option<&Path>) -> (bool, String) {
    let brig = Path::new(env!("CARGO_BIN_EXE_brig")).parent().unwrap();
    let path = std::env::var("PATH").unwrap();
    let mut shell = Command::new("sh");
    shell
        .current_dir(dir)
        .env_clear()
        .env("PATH", format!("{}:{path}", brig.display()))
        .args(["-e", "-c", script]);
    if let Some(folder) = trusted {
        shell.env("SSL_CERT_DIR", folder);
    }
    let out = shell.output().unwrap();
    let said = [out.stdout, out.stderr].concat();
    (
        out.status.success(),
        String::from_utf8_lossy(&said).into_owned(),
    )
}

struct Publisher {
    backend: Software,
    key: Key,
    chain: Vec<Vec<u8>>,
}
impl Publisher {
    /// A certificate from `authority`, until `ends`.
    fn new(dir: &Path, authority: &str, name: &str, ends: &str) -> Self {
        let backend = Software::new(true).unwrap();
        let key = backend
            .generate(Algorithm::Rsa3072, Purpose::Intake)
            .unwrap();
        let csr = certificates::csr(&backend, &key, &format!("CN={name}")).unwrap();
        std::fs::write(dir.join("leaf.csr"), csr).unwrap();
        let words = format!("ca -batch -notext -config {authority}.cnf -cert {authority}.pem -keyfile {authority}.key -in leaf.csr -out leaf.pem -extfile leaf.ext -startdate 20260101000000Z -enddate {ends}");
        openssl(dir, &words.split(' ').collect::<Vec<_>>());
        let der = |name: &str| {
            openssl(
                dir,
                &["x509", "-in", name, "-outform", "DER", "-out", "der"],
            );
            std::fs::read(dir.join("der")).unwrap()
        };
        let chain = vec![der("leaf.pem"), der(&format!("{authority}.pem"))];
        Self {
            backend,
            key,
            chain,
        }
    }
    fn sign(&self, place: &Path) {
        let list = std::fs::read(place.join("brigalow-folder/SHA256SUMS")).unwrap();
        let signed =
            cms::detached(&self.backend, &self.key, &Sha256::digest(list), &self.chain).unwrap();
        std::fs::write(place.join("SHA256SUMS.p7s"), signed.der).unwrap();
    }
    fn fingerprint(&self) -> String {
        hex(&Sha256::digest(&self.chain[0]))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn authority(dir: &Path, name: &str) {
    let words = format!("req -x509 -newkey rsa:3072 -nodes -keyout {name}.key -out {name}.pem -days 5 -subj /CN={name} -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign");
    openssl(dir, &words.split(' ').collect::<Vec<_>>());
    let config = format!("[ca]\ndefault_ca=it\n[it]\ndatabase={name}.index\nserial={name}.serial\nnew_certs_dir=.\ndefault_md=sha256\npolicy=any\n[any]\ncommonName=supplied\n");
    for (end, text) in [("index", ""), ("serial", "01\n"), ("cnf", &config)] {
        std::fs::write(dir.join(format!("{name}.{end}")), text).unwrap();
    }
}

/// What a person has: the folder that `offline.py pack` makes, and the root certificate. No key, and no source.
fn received(keys: &Path, place: &Path) -> PathBuf {
    let folder = place.join("brigalow-folder");
    std::fs::create_dir(&folder).unwrap();
    let tool = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/offline.py");
    std::fs::copy(tool, folder.join("offline.py")).unwrap();
    std::fs::write(folder.join("brigalow.tar"), "an image").unwrap();
    let about = r#"{"signed": false, "version": "0.0-test", "platform": "linux/amd64", "made": "2027-01-01T00:00:00Z", "published": true}"#;
    std::fs::write(folder.join("bundle.json"), about).unwrap();
    list(&folder);
    std::fs::copy(keys.join("root.pem"), place.join("publisher-root.pem")).unwrap();
    folder
}
fn list(folder: &Path) {
    let line = |name: &str| {
        let sum = hex(&Sha256::digest(std::fs::read(folder.join(name)).unwrap()));
        format!("{sum}  {name}\n")
    };
    let all: String = ["brigalow.tar", "bundle.json", "offline.py"]
        .map(line)
        .concat();
    std::fs::write(folder.join("SHA256SUMS"), all).unwrap();
}

#[test]
fn at_ops_07_a_signed_release_is_checked_as_the_guide_says() {
    let (keys, place) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (keys, place) = (keys.path(), place.path());
    std::fs::write(
        keys.join("leaf.ext"),
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n",
    )
    .unwrap();
    authority(keys, "root");
    authority(keys, "another-root");
    const LATER: &str = "20991231235959Z";
    let publisher = Publisher::new(keys, "root", "publisher", LATER);
    let folder = received(keys, place);
    let [who, files, brig, ..] = commands()[..] else {
        panic!("the guide has fewer commands than this expects");
    };
    assert!(who.starts_with("openssl cms") && brig.starts_with("brig verify"));
    let shown = |said: &str| said.replace(':', "").to_lowercase();

    publisher.sign(place);
    let (fine, said) = run(place, who, None);
    assert!(
        fine && said.contains("CMS Verification successful"),
        "{said}"
    );
    assert!(shown(&said).contains(&publisher.fingerprint()), "{said}");
    let (fine, said) = run(place, files, None);
    assert!(fine && said.contains("Brigalow 0.0-test"), "{said}");
    let (fine, said) = run(place, brig, None);
    assert!(
        fine && shown(&said).contains(&publisher.fingerprint()),
        "{said}"
    );

    // A changed file. The list and its signature are still good, and the second step finds it.
    std::fs::write(folder.join("brigalow.tar"), "another image").unwrap();
    assert!(run(place, who, None).0);
    let (fine, said) = run(place, files, None);
    assert!(!fine && said.contains("brigalow.tar: FAILED"), "{said}");
    // It never gets as far as running something from the folder.
    assert!(!said.contains("isn't the folder that was packed"), "{said}");
    // So the list is changed to match.
    list(&folder);
    assert!(run(place, files, None).0);
    for check in [who, brig] {
        let (fine, said) = run(place, check, None);
        assert!(!fine, "a changed list: {said}");
    }

    // Somebody from another authority, also where the computer itself trusts that authority.
    let trusted = keys.join("trusted");
    std::fs::create_dir(&trusted).unwrap();
    std::fs::copy(keys.join("another-root.pem"), trusted.join("one.pem")).unwrap();
    openssl(keys, &["rehash", trusted.to_str().unwrap()]);
    Publisher::new(keys, "another-root", "stranger", LATER).sign(place);
    for check in [who, brig] {
        let (fine, said) = run(place, check, Some(&trusted));
        assert!(!fine, "a stranger: {said}");
    }
    // This is why the guide says not to leave those options out.
    let loose = who.replace("-no-CApath -no-CAstore ", "");
    assert!(loose != who && run(place, &loose, Some(&trusted)).0);

    // Somebody else from the same authority gets through, and only the fingerprint shows it.
    let colleague = Publisher::new(keys, "root", "colleague", LATER);
    colleague.sign(place);
    for check in [who, brig] {
        let (fine, said) = run(place, check, None);
        assert!(
            fine && shown(&said).contains(&colleague.fingerprint()),
            "{said}"
        );
        assert!(!shown(&said).contains(&publisher.fingerprint()), "{said}");
    }

    // A certificate that has ended, and no timestamp.
    Publisher::new(keys, "root", "expired", "20260601000000Z").sign(place);
    let (fine, said) = run(place, who, None);
    assert!(!fine && said.contains("certificate has expired"), "{said}");
    assert!(!run(place, brig, None).0);

    // The right one still works, so none of those were refused for another reason.
    publisher.sign(place);
    assert!(run(place, who, None).0 && run(place, files, None).0 && run(place, brig, None).0);
}
