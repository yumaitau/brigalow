//! One way in for everything the portal signs. The file's name says which kind it is.
use crate::{
    authenticode::{self, Comments},
    office, program, DigestAlgorithm, Error, Result,
};
use brigalow_core::intake::{kind, Kind};
use sha2::{Digest, Sha256};

/// Whether this file could be signed, and if not, what the person who uploaded it should do.
pub fn check(name: &str, content: &[u8]) -> std::result::Result<(), String> {
    match kind(name) {
        Kind::Script => authenticode::check(Comments::of(name), content).map_err(|e| e.to_string()),
        Kind::Macros => office::check(name, content).map_err(|e| e.to_string()),
        Kind::Program => program::check(name, content).map_err(|e| e.to_string()),
    }
}
/// Whether a compound file has more streams and folders in it than this. A file can arrange them so that finding one
/// means walking past all the others, so without a limit a small file could take minutes to read.
pub(crate) fn crowded<F>(file: &cfb::CompoundFile<F>, most: usize) -> bool {
    // The file itself counts as the first.
    file.walk().nth(most + 1).is_some()
}
/// What a reviewer reads. An Office file has a heading for each module, and an installer one for each part.
pub fn source(name: &str, content: &[u8]) -> Option<String> {
    match kind(name) {
        Kind::Script => authenticode::source(Comments::of(name), content),
        Kind::Macros => office::inspect(name, content).ok().map(|l| l.text),
        Kind::Program => program::inspect(name, content).ok().map(|l| l.text),
    }
}
/// The hash that a file is really signed with, when a policy asks for this one. Macros always have SHA-256: nobody has
/// shown that Office reads another.
pub fn hash_for(name: &str, asked: DigestAlgorithm) -> DigestAlgorithm {
    match kind(name) {
        Kind::Macros => DigestAlgorithm::Sha256,
        Kind::Script | Kind::Program => asked,
    }
}
/// The only value the signing key ever sees for this file.
pub fn digest(name: &str, content: &[u8], hash: DigestAlgorithm) -> Result<Vec<u8>> {
    match kind(name) {
        Kind::Script => authenticode::digest(Comments::of(name), content, hash),
        Kind::Macros if !hash.is_usual() => Err(Error::Algorithm),
        Kind::Macros => office::digest(name, content).map(|d| d.to_vec()),
        Kind::Program => program::digest(name, content, hash),
    }
}
/// What a file is known by after it's signed. For a script, program or installer, it's the hash Windows works out, which
/// is the same with or without a signature. App Control calls it the file's hash. It isn't what the key signs: that
/// covers this and more. Windows has nothing like it for an Office file, so that's the hash of the whole file.
pub fn fingerprint(name: &str, content: &[u8]) -> Result<[u8; 32]> {
    match kind(name) {
        Kind::Script => authenticode::fingerprint(Comments::of(name), content),
        Kind::Macros => Ok(Sha256::digest(content).into()),
        Kind::Program => program::fingerprint(name, content),
    }
}
/// The signed file. Refuses any signature that doesn't verify for this one.
pub fn embed(
    name: &str,
    content: &[u8],
    chain: &[Vec<u8>],
    signature: &[u8],
    timestamp: Option<&[u8]>,
    hash: DigestAlgorithm,
) -> Result<Vec<u8>> {
    match kind(name) {
        Kind::Script => {
            let comments = Comments::of(name);
            authenticode::embed(comments, content, chain, signature, timestamp, hash)
        }
        Kind::Macros if !hash.is_usual() => Err(Error::Algorithm),
        Kind::Macros => office::embed(name, content, chain, signature, timestamp),
        Kind::Program => program::embed(name, content, chain, signature, timestamp, hash),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        office::sample::Sample,
        program::sample::{Installer, Program},
    };
    #[test]
    fn what_a_file_is_known_by_isnt_what_gets_signed() {
        let wide: Vec<u8> = "Get-Date\r\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let known = fingerprint("a.ps1", b"Get-Date\r\n").unwrap();
        assert_eq!(known, <[u8; 32]>::from(Sha256::digest(wide)));
        assert_ne!(
            known.to_vec(),
            digest("a.ps1", b"Get-Date\r\n", DigestAlgorithm::Sha256).unwrap()
        );
        let program = Program::default().build();
        assert_ne!(
            fingerprint("a.exe", &program).unwrap().to_vec(),
            digest("a.exe", &program, DigestAlgorithm::Sha256).unwrap()
        );
    }
    /// AT-POL-07: a program can need more people than a script, so another name must never get one an easier rule.
    #[test]
    fn a_file_is_only_taken_as_what_it_is() {
        let exe = Program::default().build();
        let workbook = Sample::new("xlsm", "Sub Calc()\r\n    MsgBox 1\r\nEnd Sub\r\n").build();
        let files = [
            (Kind::Script, b"Get-Date\r\n".to_vec()),
            (Kind::Macros, workbook.clone()),
            (Kind::Program, exe.clone()),
            (Kind::Program, Installer::default().build()),
        ];
        for (is, file) in &files {
            for end in [
                "ps1", "psm1", "psd1", "ps1xml", "xlsm", "docm", "exe", "msi",
            ] {
                let name = format!("a.{end}");
                if kind(&name) != *is {
                    assert!(check(&name, file).is_err(), "{is:?} as {name}");
                }
            }
        }
        // A program with a workbook after it can pass for the workbook. Then only the macros are signed, so Windows still
        // has no signature for the program.
        let both = [exe, workbook].concat();
        if check("a.xlsm", &both).is_ok() {
            let hash = DigestAlgorithm::Sha256;
            let macros = digest("a.xlsm", &both, hash).unwrap();
            assert_ne!(digest("a.exe", &both, hash).ok(), Some(macros));
        }
        assert!(check("a.ps1", &both).is_err());
    }
    /// Brigalow keeps the signature and puts the signed file together again for each download. If what gets signed
    /// ever changes, nobody can download files that were signed before. If one of these fails, keep the old way of
    /// working it out as well, and use it for files signed with it.
    #[test]
    fn what_gets_signed_never_changes() {
        let hex = |name: &str, file: &[u8]| -> String {
            let digest = digest(name, file, DigestAlgorithm::Sha256).unwrap();
            digest.iter().map(|b| format!("{b:02x}")).collect()
        };
        let library = Program {
            library: true,
            ..Default::default()
        };
        let workbook = Sample::new("xlsm", "Sub Calc()\r\n    MsgBox 1\r\nEnd Sub\r\n").build();
        let mut wide = vec![0xff, 0xfe];
        wide.extend("Get-Date\r\n".encode_utf16().flat_map(u16::to_le_bytes));
        let found = [
            hex("a.ps1", b"Get-Service | Select-Object Name\r\n"),
            hex("a.ps1", b"\xef\xbb\xbfWrite-Output 'caf\xc3\xa9'\r\n"),
            hex("a.ps1", &wide),
            hex("a.xlsm", &workbook),
            hex("a.exe", &Program::default().build()),
            hex("a.dll", &library.build()),
            hex("a.msi", &Installer::default().build()),
        ];
        assert_eq!(
            found,
            [
                "d798a6dce6fa23b3ccfc08dc70a0e4256a8b7f20c372db858430e978b50ca979",
                "937ee3e7dbf42e288415f8e48ecb1e13968981afd8dc6645cd49f4f6516d5bed",
                "f3d02d32e219ba7041709e5ce89b8a996d6c1ae2f83a7c0c2621fe4249ef9056",
                "7f8542c98ce18ade6c2f6d0e93cde34371fa4c2394ffd70062c1d3d993c67551",
                "446e7bfbf461e9f4eafa36aad1ce10e6564602602e3cc9c865d6cf4f137d14f0",
                "2d7d592903f5eb2795460bbdb682d12662c54e768b39e30c58c46c4caaa05ada",
                "181bc6b1c874d441735c2b850731e902d43fee737f4a3b57570522c2367c3bda",
            ]
        );
    }
}
