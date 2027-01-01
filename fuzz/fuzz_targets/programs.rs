#![no_main]
//! Damages a good program and a good installer in every way the fuzzer can think of. Nothing may crash Brigalow,
//! and whatever it still accepts has to give the same hash twice.
use brigalow_core::keys::DigestAlgorithm;
use brigalow_core::programs;
use brigalow_crypto::program::{
    digest, inspect,
    sample::{Installer, Program},
};
use std::sync::OnceLock;

fn good() -> &'static [(&'static str, Vec<u8>); 2] {
    static GOOD: OnceLock<[(&str, Vec<u8>); 2]> = OnceLock::new();
    GOOD.get_or_init(|| {
        let installer = Installer {
            maker: "Example",
            actions: vec![
                ("A", 38, "", "x = 1"),
                ("B", 6, "Script", ""),
                ("C", 34, "Dir", "a.exe"),
            ],
            binaries: vec![("Script", "y = 2")],
            services: vec!["Agent"],
            registry: vec![(2, "Software\\Example", "Name", "Value")],
            files: vec![("a.exe", 1)],
            cabinet: "a.cab",
        };
        [
            ("fuzz.exe", Program::default().build()),
            ("fuzz.msi", installer.build()),
        ]
    })
}
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((kind, data)) = data.split_first() else {
        return;
    };
    let (name, file) = match kind % 5 {
        0 => ("fuzz.exe", data.to_vec()),
        1 => ("fuzz.msi", data.to_vec()),
        4 => {
            let text = String::from_utf8_lossy(data).into_owned();
            programs::command(&text);
            let lines: Vec<String> = text.lines().map(String::from).collect();
            programs::script(&lines);
            let mut parts = text.splitn(3, '\0');
            let key = parts.next().unwrap_or("");
            let name = parts.next().unwrap_or("Debugger");
            let value = parts.next().unwrap_or(&text);
            programs::setting(key, name, value);
            let mut scanner = programs::Scanner::default();
            scanner.feed(&text);
            let _ = scanner.finish();
            programs::addresses(&[text]);
            return;
        }
        k => {
            let (name, good) = &good()[usize::from(k) - 2];
            let mut file = good.clone();
            // Each four bytes change one byte of the good file.
            for edit in data.as_chunks::<4>().0 {
                let at =
                    usize::from(edit[0]) << 16 | usize::from(edit[1]) << 8 | usize::from(edit[2]);
                let at = at % file.len();
                file[at] = edit[3];
            }
            (*name, file)
        }
    };
    if let Ok(listing) = inspect(name, &file) {
        // Every finding that names a line points at one.
        let lines = listing.text.lines().count();
        assert!(listing
            .findings
            .iter()
            .all(|f| f.line.unwrap_or(1) as usize <= lines.max(1)));
    }
    for hash in [
        DigestAlgorithm::Sha256,
        DigestAlgorithm::Sha384,
        DigestAlgorithm::Sha512,
    ] {
        if let Ok(first) = digest(name, &file, hash) {
            assert_eq!(first.len(), hash.length());
            assert_eq!(first, digest(name, &file, hash).unwrap());
        }
    }
});
