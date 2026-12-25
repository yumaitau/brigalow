#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if data.len() > 65536 {
        return;
    }
    if let Ok(sub) = serde_json::from_slice::<brigalow_core::policy::Submission>(data) {
        let _ = sub.valid();
    }
    if let Ok(policy) = serde_json::from_slice::<brigalow_core::policy::Policy>(data) {
        let _ = policy.valid();
    }
    if let Ok(report) = serde_json::from_slice::<brigalow_core::intake::Report>(data) {
        use brigalow_core::intake::WithoutReview::*;
        for choice in [Nothing, Plain, Reports] {
            let _ = report.verdict(report.nonce, "fuzz.ps1", &report.sha256, choice);
        }
    }
    if let Ok(rule) = serde_json::from_slice::<brigalow_core::approvals::Rule>(data) {
        let _ = rule.valid();
    }
    if let Ok(approval) = serde_json::from_slice::<brigalow_core::approvals::Approval>(data) {
        let _ = approval.status(1_700_000_000);
    }
    let _ = serde_json::from_slice::<brigalow_core::gates::Result>(data);
    let text = String::from_utf8_lossy(data);
    let _ = brigalow_core::intake::valid_name(&text);
    let _ = brigalow_core::intake::file_type(&text);
    let _ = brigalow_core::approvals::reason(brigalow_core::approvals::Decision::Deny, Some(&text));
    let _ = brigalow_core::intel::observables(&text);
    let _ = brigalow_core::intel::pattern(&text);
    for kind in brigalow_core::intel::Kind::EVERY {
        let _ = brigalow_core::intel::normalise(kind, &text);
    }
    let _ = brigalow_core::intel::within(&text, &text);
});
