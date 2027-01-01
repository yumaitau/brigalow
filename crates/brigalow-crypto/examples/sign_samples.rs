//! Signs every script, program and installer in a folder with each hash Brigalow can use, with a throwaway authority, for
//! `scripts/windows/test_hashes.ps1`. The signed files go in folders called sha256, sha384 and sha512, and the
//! certificates in root.cer and publisher.cer. It needs openssl. The key is only in memory.
use brigalow_core::Purpose;
use brigalow_crypto::{
    artifact, certificates, software::Software, Algorithm, DigestAlgorithm, KeyBackend,
};
use std::{path::Path, process::Command};

fn openssl(dir: &Path, args: &str) {
    let done = Command::new("openssl")
        .current_dir(dir)
        .args(args.split(' '))
        .output();
    let done = done.expect("openssl is required");
    assert!(
        done.status.success(),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
}
fn main() {
    let folder = std::env::args().nth(1).expect("say which folder");
    let dir = Path::new(&folder);
    let backend = Software::new(true).unwrap();
    let key = backend
        .generate(Algorithm::Rsa3072, Purpose::Intake)
        .unwrap();
    let request = certificates::csr(&backend, &key, "CN=Hash test").unwrap();
    std::fs::write(dir.join("leaf.csr"), request).unwrap();
    // The authority's own settings are in a file, because Windows' openssl can have none.
    std::fs::write(dir.join("ca.cnf"), "[req]\ndistinguished_name=dn\nx509_extensions=ca\nprompt=no\n[dn]\nCN=Hash test root\n[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n[leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n").unwrap();
    openssl(
        dir,
        "req -x509 -newkey rsa:3072 -nodes -keyout ca.key -out ca.pem -days 2 -config ca.cnf",
    );
    openssl(dir, "x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile ca.cnf -extensions leaf -outform DER -out publisher.cer");
    openssl(dir, "x509 -in ca.pem -outform DER -out root.cer");
    std::fs::remove_file(dir.join("ca.key")).unwrap();
    let chain = vec![std::fs::read(dir.join("publisher.cer")).unwrap()];
    for hash in [
        DigestAlgorithm::Sha256,
        DigestAlgorithm::Sha384,
        DigestAlgorithm::Sha512,
    ] {
        let to = dir.join(hash.name().to_lowercase().replace('-', ""));
        std::fs::create_dir_all(&to).unwrap();
        for file in std::fs::read_dir(dir).unwrap() {
            let path = file.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_string();
            let end = name.rsplit('.').next().unwrap();
            if !["ps1", "psm1", "exe", "dll", "msi"].contains(&end) {
                continue;
            }
            let content = std::fs::read(&path).unwrap();
            let digest = artifact::digest(&name, &content, hash).unwrap();
            let signature = backend.sign_digest(&key, hash, &digest).unwrap();
            let signed = artifact::embed(&name, &content, &chain, &signature, None, hash).unwrap();
            std::fs::write(to.join(&name), signed).unwrap();
            println!("{} {name}", hash.name());
        }
    }
}
