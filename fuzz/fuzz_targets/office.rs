#![no_main]
//! Damages a good Office file in every way the fuzzer can think of. Whatever Brigalow still accepts has to read
//! the same after it's rewritten for signing, because that's the copy people get.
use brigalow_core::{intel, macros};
use brigalow_crypto::office::{inspect, sample::Sample, unsigned, Kind};
use std::sync::OnceLock;

const NAME: &str = "fuzz.xlsm";
struct Good {
    sample: Sample,
    project: Vec<u8>,
    dir: Vec<u8>,
}
fn good() -> &'static Good {
    static GOOD: OnceLock<Good> = OnceLock::new();
    GOOD.get_or_init(|| {
        let code = "Sub Workbook_Open()\r\n    Shell \"calc\"\r\nEnd Sub\r\n";
        let sample = Sample::new("xlsm", code)
            .with("Module1", Kind::Module, code)
            .with("Form1", Kind::Form, code);
        Good {
            project: sample.project(),
            dir: sample.dir(),
            sample,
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
    let file = match kind % 4 {
        0 => data.to_vec(),
        1 => good.sample.wrap(damaged(good.project.clone())),
        2 => good.sample.wrap(good.sample.project_with(&damaged(good.dir.clone()))),
        _ => {
            let text = String::from_utf8_lossy(data);
            macros::review(&text);
            intel::observables(&macros::spoken(&text));
            return;
        }
    };
    if let Ok(before) = inspect(NAME, &file) {
        let signed = unsigned(NAME, &file).expect("what can be read can be signed");
        let after = inspect(NAME, &signed).expect("what's signed can be read");
        assert_eq!(before.text, after.text);
        assert_eq!(signed, unsigned(NAME, &signed).unwrap());
    }
});
