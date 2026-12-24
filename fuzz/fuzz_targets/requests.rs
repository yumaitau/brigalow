#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if data.len() > 65536 {
        return;
    }
    let _ = serde_json::from_slice::<brigalow_core::policy::Submission>(data);
    let _ = serde_json::from_slice::<brigalow_core::policy::Policy>(data);
    let _ = serde_json::from_slice::<brigalow_core::intake::Report>(data);
    let _ = serde_json::from_slice::<brigalow_core::approvals::Rule>(data);
    let _ = serde_json::from_slice::<brigalow_core::approvals::Approval>(data);
    let _ = serde_json::from_slice::<brigalow_core::gates::Result>(data);
    let text = String::from_utf8_lossy(data);
    let _ = brigalow_core::intel::observables(&text);
    let _ = brigalow_core::intel::pattern(&text);
    for kind in brigalow_core::intel::Kind::EVERY {
        let _ = brigalow_core::intel::normalise(kind, &text);
    }
    let _ = brigalow_core::intel::within(&text, &text);
});
