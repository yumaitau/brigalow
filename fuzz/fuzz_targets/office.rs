#![no_main]
//! Damages a good Office file in every way the fuzzer can think of. Whatever Brigalow still accepts has to read
//! the same after it's rewritten for signing, because that's the copy people get.
use brigalow_core::{intel, macros};
use brigalow_crypto::office::{digest, inspect, sample::Sample, unsigned, Kind};
use std::sync::OnceLock;

const NAME: &str = "fuzz.xlsm";
struct Good {
    sample: Sample,
    project: Vec<u8>,
    dir: Vec<u8>,
    docm: Vec<u8>,
    pptm: Vec<u8>,
}
fn good() -> &'static Good {
    static GOOD: OnceLock<Good> = OnceLock::new();
    GOOD.get_or_init(|| {
        let code = "Sub Workbook_Open()\r\n    Shell \"calc\"\r\nEnd Sub\r\n";
        let sample = Sample::new("xlsm", code)
            .with("Module1", Kind::Module, code)
            .with("Form1", Kind::Form, code);
        let docm = Sample::new("docm", code).build();
        let pptm = Sample::new("pptm", code).build();
        Good {
            project: sample.project(),
            dir: sample.dir(),
            sample,
            docm,
            pptm,
        }
    })
}
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let Some((kind, data)) = data.split_first() else {
        return;
    };
    let good = good();
    // Each four bytes change one byte of the good file.
    let damaged = |mut file: Vec<u8>| {
        for edit in data.as_chunks::<4>().0 {
            let at = usize::from(edit[0]) << 16 | usize::from(edit[1]) << 8 | usize::from(edit[2]);
            let at = at % file.len();
            file[at] = edit[3];
        }
        file
    };
    let (name, file) = match kind % 6 {
        0 => (NAME, data.to_vec()),
        1 => (NAME, good.sample.wrap(damaged(good.project.clone()))),
        2 => (
            NAME,
            good.sample
                .wrap(good.sample.project_with(&damaged(good.dir.clone()))),
        ),
        3 => ("fuzz.docm", damaged(good.docm.clone())),
        4 => ("fuzz.pptm", damaged(good.pptm.clone())),
        _ => {
            let text = String::from_utf8_lossy(data);
            macros::review(&text);
            intel::observables(&macros::spoken(&text));
            macros::summary::of(&text, std::iter::empty());
            return;
        }
    };
    if let Ok(before) = inspect(name, &file) {
        let signed = unsigned(name, &file).expect("what can be read can be signed");
        let after = inspect(name, &signed).expect("what's signed can be read");
        assert_eq!(before.text, after.text);
        assert_eq!(signed, unsigned(name, &signed).unwrap());
        let first = digest(name, &file).expect("what can be read can be hashed");
        assert_eq!(first, digest(name, &file).unwrap());
    }
});
