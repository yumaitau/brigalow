//! AT-CERT-03: what an authority's own list says about a signing certificate. OpenSSL makes the authorities and the lists.
use brigalow_crypto::revocation::{standing, List, Standing, LARGEST};
use std::{path::Path, process::Command};

const CONFIG: &str = "[ca]\ndefault_ca=it\n[it]\ndatabase=$ENV::NAME.db\nserial=$ENV::NAME.serial\ncrlnumber=$ENV::NAME.number\nnew_certs_dir=.\ncertificate=$ENV::NAME.pem\nprivate_key=$ENV::NAME.key\ndefault_md=sha256\ndefault_days=30\ndefault_crl_days=7\npolicy=any\nunique_subject=no\nx509_extensions=leaf\n[any]\ncommonName=supplied\n[issuer]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n[leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n[placed]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\ncrlDistributionPoints=URI:http://pki.example/part.crl\n[part]\nissuingDistributionPoint=critical,@where\n[where]\nfullname=URI:http://pki.example/part.crl\n";

/// Runs OpenSSL as one of the authorities here.
fn openssl(dir: &Path, authority: &str, words: &str) -> Vec<u8> {
    let out = Command::new("openssl")
        .current_dir(dir)
        .env("NAME", authority)
        .args(words.split(' '))
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{words}: {said}");
    out.stdout
}
fn der(dir: &Path, name: &str) -> Vec<u8> {
    openssl(dir, name, &format!("x509 -in {name}.pem -outform DER"))
}
fn set_up(dir: &Path) {
    std::fs::write(dir.join("ca.cnf"), CONFIG).unwrap();
    for name in ["root", "issuer", "other"] {
        std::fs::write(dir.join(format!("{name}.db")), "").unwrap();
        std::fs::write(dir.join(format!("{name}.serial")), "1000\n").unwrap();
        std::fs::write(dir.join(format!("{name}.number")), "01\n").unwrap();
    }
    let new = "-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes";
    let own = "-x509 -days 60 -config ca.cnf -extensions issuer";
    openssl(
        dir,
        "root",
        &format!("req {new} {own} -subj /CN=Root -keyout root.key -out root.pem"),
    );
    // The same name as the real one, and another key.
    openssl(
        dir,
        "other",
        &format!("req {new} {own} -subj /CN=Issuer -keyout other.key -out other.pem"),
    );
    for (by, name, kind, subject) in [
        ("root", "issuer", "issuer", "Issuer"),
        ("issuer", "one", "leaf", "One"),
        ("issuer", "two", "leaf", "Two"),
        ("issuer", "three", "placed", "Three"),
    ] {
        let ask = format!("req -new {new} -subj /CN={subject} -keyout {name}.key -out {name}.csr");
        openssl(dir, by, &ask);
        let sign = format!("ca -batch -notext -config ca.cnf -extensions {kind} -in {name}.csr");
        openssl(dir, by, &format!("{sign} -out {name}.pem"));
    }
}
/// The list an authority would publish now, as PEM.
fn publish(dir: &Path, authority: &str, extra: &str) -> Vec<u8> {
    let name = format!("{authority}.crl");
    openssl(
        dir,
        authority,
        &format!("ca -gencrl -config ca.cnf -out {name}{extra}"),
    );
    std::fs::read(dir.join(name)).unwrap()
}

#[test]
fn a_list_from_the_right_authority_decides() {
    let temp = tempfile::tempdir().unwrap();
    let d = temp.path();
    set_up(d);
    let root = [der(d, "root")];
    let chain = |leaf| [der(d, leaf), der(d, "issuer")];
    let (one, two, three) = (chain("one"), chain("two"), chain("three"));
    let clock = std::time::SystemTime::now();
    let now = clock
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ask = |chain: &[Vec<u8>], lists: &[&List], later: u64| {
        standing(chain, &root, lists, now, now + later).unwrap()
    };
    let empty = List::read(&publish(d, "issuer", "")).unwrap();
    assert_eq!(empty.issuer, "CN=Issuer");
    assert_eq!(ask(&one, &[&empty], 0), Standing::Good);
    // Seven days later it's too old to say that, and it's the same without a list or with somebody else's.
    assert_eq!(ask(&one, &[&empty], 8 * 86_400), Standing::Unknown);
    assert_eq!(ask(&one, &[], 0), Standing::Unknown);
    let roots = List::read(&publish(d, "root", "")).unwrap();
    assert_eq!(ask(&one, &[&roots], 0), Standing::Unknown);
    assert_eq!(ask(&one, &[&roots, &empty], 0), Standing::Good);

    openssl(
        d,
        "issuer",
        "ca -config ca.cnf -revoke one.pem -crl_reason keyCompromise",
    );
    let pem = publish(d, "issuer", "");
    let full = List::read(&pem).unwrap();
    for lists in [&[&full][..], &[&roots, &full]] {
        assert_eq!(ask(&one, lists, 0), Standing::Revoked);
        assert_eq!(ask(&two, lists, 0), Standing::Good);
    }
    // A list from before doesn't hide the new one, whichever comes first.
    for lists in [[&empty, &full], [&full, &empty]] {
        assert_eq!(ask(&one, &lists, 0), Standing::Revoked);
    }
    // An old list still says that a certificate was revoked.
    assert_eq!(ask(&one, &[&full], 8 * 86_400), Standing::Revoked);
    // Most authorities publish it in this form.
    let binary = openssl(d, "issuer", "crl -in issuer.crl -outform DER");
    let binary = List::read(&binary).unwrap();
    assert_eq!(ask(&one, &[&binary], 0), Standing::Revoked);

    // Somebody else's list with the authority's name says nothing, good or bad.
    std::fs::copy(d.join("issuer.db"), d.join("other.db")).unwrap();
    let forged = List::read(&publish(d, "other", "")).unwrap();
    assert_eq!(forged.issuer, "CN=Issuer");
    for chain in [&one, &two] {
        assert_eq!(ask(chain, &[&forged], 0), Standing::Unknown);
    }
    // It doesn't get in the way of a real one either.
    assert_eq!(ask(&two, &[&forged, &full], 0), Standing::Good);
    assert_eq!(ask(&one, &[&forged, &full], 0), Standing::Revoked);
    // A list with the name of a place only counts for a certificate that points there.
    let part = List::read(&publish(d, "issuer", " -crlexts part")).unwrap();
    assert_eq!(ask(&two, &[&part], 0), Standing::Unknown);
    assert_eq!(ask(&three, &[&part], 0), Standing::Good);
    assert_eq!(ask(&one, &[&part], 0), Standing::Revoked);

    // The authority above can revoke the one that issued it.
    openssl(d, "root", "ca -config ca.cnf -revoke issuer.pem");
    let roots = List::read(&publish(d, "root", "")).unwrap();
    assert_eq!(ask(&two, &[&full, &roots], 0), Standing::Revoked);

    // A list made after a certificate ended can't clear it, because authorities take those off. That's how an old file with
    // a timestamp would be checked.
    let ask_short = "req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=Short -keyout short.key -out short.csr";
    openssl(d, "issuer", ask_short);
    openssl(
        d,
        "issuer",
        "ca -batch -notext -config ca.cnf -extensions leaf -days 1 -in short.csr -out short.pem",
    );
    let short = chain("short");
    // Issued after `now`, so check it at a clock read after OpenSSL signed it.
    let short_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let day = |days: u64| {
        let t = std::time::Duration::from_secs(short_at + days * 86_400);
        let t = der::DateTime::from_unix_duration(t).unwrap();
        let (h, m, s) = (t.hour(), t.minutes(), t.seconds());
        format!(
            "{:04}{:02}{:02}{h:02}{m:02}{s:02}Z",
            t.year(),
            t.month(),
            t.day()
        )
    };
    let dates = format!(" -crl_lastupdate {} -crl_nextupdate {}", day(2), day(9));
    let later = List::read(&publish(d, "issuer", &dates)).unwrap();
    assert_eq!(
        standing(&short, &root, &[&later], short_at, short_at + 3 * 86_400).unwrap(),
        Standing::Unknown
    );
    assert_eq!(
        standing(&two, &root, &[&later], short_at, short_at + 3 * 86_400).unwrap(),
        Standing::Good
    );

    // What isn't a list is an error, and so is a chain that leads nowhere.
    for bad in [&b"<html>"[..], &[], &der(d, "one"), &pem[..pem.len() / 2]] {
        assert!(List::read(bad).is_err());
    }
    assert!(List::read(&vec![0x30; LARGEST + 1]).is_err());
    assert!(standing(&one[..1], &root, &[&full], now, now).is_err());
}
