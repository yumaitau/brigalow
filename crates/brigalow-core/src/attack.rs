//! Which MITRE ATT&CK techniques a finding is related to. It explains findings to reviewers and lets a
//! security team search for them. It never changes a result: ordinary scripts use these too.
//!
//! IDs were checked against ATT&CK's own feed on 2026-12-23. A name is only shown if the feed still has
//! that ID, so one that MITRE retires disappears instead of misleading anyone.
use crate::intake::Finding;

const POWERSHELL: &str = "T1059.001";
const VISUAL_BASIC: &str = "T1059.005";

pub fn techniques(finding: &Finding) -> &'static [&'static str] {
    let detail = finding.detail.to_ascii_lowercase();
    let mentions = |word: &str| detail.contains(word);
    match finding.rule.as_str() {
        "encoded-command" => &["T1027.010", POWERSHELL],
        "child-powershell" | "dynamic-code" | "execution-policy" => &[POWERSHELL],
        "download-and-run" => &["T1105", POWERSHELL],
        "hidden-code" => &["T1140", POWERSHELL],
        "network-command" => &["T1105"],
        "defender-tamper" | "amsi-bypass" => &["T1685"],
        "log-tamper" => &["T1685.005"],
        "native-injection" => &["T1055"],
        "credential-theft" => &["T1003"],
        "reflective-load" => &["T1620"],
        "remote-command" => &["T1021.006"],
        "stored-password" => &["T1552.001"],
        "compiled-code" => &["T1027.004"],
        "deleted-file" => &["T1070.004"],
        "macro-autorun" | "macro-runs-program" | "macro-dynamic-code" => &[VISUAL_BASIC],
        "macro-download-and-run" => &["T1105", VISUAL_BASIC],
        "macro-hidden-text" => &["T1140", VISUAL_BASIC],
        "macro-windows-api" => &["T1106"],
        "macro-registry" => &["T1112"],
        "macro-wmi" => &["T1047"],
        "macro-remote-template" => &["T1221"],
        "macro-changes-macros" => &["T1137.001"],
        "macro-security-tamper" => &["T1553.006"],
        "program-packed" => &["T1027.002"],
        "program-injects" => &["T1055"],
        "program-watches-keys" => &["T1056.001"],
        "program-claims" => &["T1036.005"],
        "program-services" | "installer-service" => &["T1543.003"],
        "installer-autorun" => &["T1547.001"],
        "installer-certificate" => &["T1553.004"],
        "installer-hijack" => &["T1546.012"],
        "installer-runs" => &["T1218.007"],
        "system-tool-abuse" if mentions("certutil") => &["T1140", "T1105"],
        "system-tool-abuse" if mentions("bitsadmin") => &["T1197"],
        "system-tool-abuse" if mentions("cmstp") => &["T1218.003"],
        "system-tool-abuse" if mentions("installutil") => &["T1218.004"],
        "system-tool-abuse" if mentions("mshta") => &["T1218.005"],
        "system-tool-abuse" if mentions("regsvr32") => &["T1218.010"],
        "system-tool-abuse" if mentions("rundll32") => &["T1218.011"],
        "system-tool-abuse" if mentions("msbuild") => &["T1127.001"],
        "system-tool-abuse" if mentions("wmic") => &["T1047"],
        "system-tool-abuse" => &["T1059.005"],
        "system-change" if mentions("scheduledtask") => &["T1053.005"],
        "system-change" if mentions("localuser") => &["T1136.001"],
        "system-change" if mentions("localgroupmember") => &["T1098.007"],
        "system-change" => &["T1543.003"],
        _ => &[],
    }
}
/// Every technique these findings are related to, each once, in the order they appear.
pub fn all(findings: &[Finding]) -> Vec<&'static str> {
    let mut out = vec![];
    for id in findings.iter().flat_map(|f| techniques(f)) {
        if !out.contains(id) {
            out.push(*id);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intake::Severity;
    fn finding(rule: &str, detail: &str) -> Finding {
        Finding {
            rule: rule.into(),
            severity: Severity::Medium,
            detail: detail.into(),
            line: None,
        }
    }
    #[test]
    fn rules_the_sandbox_really_has_are_mapped() {
        let rules = include_str!("../../../deploy/sandbox/analyse.ps1");
        for rule in [
            "encoded-command",
            "child-powershell",
            "dynamic-code",
            "execution-policy",
            "download-and-run",
            "hidden-code",
            "network-command",
            "defender-tamper",
            "amsi-bypass",
            "log-tamper",
            "native-injection",
            "credential-theft",
            "reflective-load",
            "remote-command",
            "stored-password",
            "compiled-code",
            "system-tool-abuse",
            "system-change",
        ] {
            assert!(rules.contains(&format!("'{rule}'")), "{rule} isn't a rule");
            assert!(!techniques(&finding(rule, "")).is_empty(), "{rule}");
        }
        assert!(techniques(&finding("can-change-things", "")).is_empty());
        let rules = concat!(
            include_str!("macros.rs"),
            include_str!("programs.rs"),
            include_str!("../../brigalow-crypto/src/program/pe.rs"),
            include_str!("../../brigalow-crypto/src/program/msi.rs"),
            include_str!("../../brigalow-crypto/src/office/mod.rs")
        );
        for rule in [
            "macro-autorun",
            "macro-runs-program",
            "macro-dynamic-code",
            "macro-download-and-run",
            "macro-hidden-text",
            "macro-windows-api",
            "macro-registry",
            "macro-wmi",
            "macro-remote-template",
            "macro-changes-macros",
            "macro-security-tamper",
            "program-packed",
            "program-injects",
            "program-watches-keys",
            "program-claims",
            "program-services",
            "installer-service",
            "installer-autorun",
            "installer-certificate",
            "installer-hijack",
            "installer-runs",
        ] {
            assert!(
                rules.contains(&format!("\"{rule}\"")),
                "{rule} isn't a rule"
            );
            assert!(!techniques(&finding(rule, "")).is_empty(), "{rule}");
        }
    }
    #[test]
    fn the_same_technique_is_listed_once() {
        let found = [
            finding("download-and-run", ""),
            finding("dynamic-code", ""),
            finding("system-tool-abuse", "Runs wmic, which is often misused"),
        ];
        assert_eq!(all(&found), ["T1105", "T1059.001", "T1047"]);
    }
    #[test]
    fn ids_look_like_attack_ids() {
        for (rule, detail) in [
            ("system-change", "New-LocalUser"),
            ("system-change", "register-scheduledtask"),
            ("system-tool-abuse", "mshta"),
            ("system-tool-abuse", "CertUtil.exe"),
            ("system-tool-abuse", "InstallUtil.exe"),
            ("system-tool-abuse", "MSBuild.exe"),
            ("system-tool-abuse", "CMSTP.exe"),
            ("log-tamper", ""),
        ] {
            for id in techniques(&finding(rule, detail)) {
                let (main, sub) = id
                    .strip_prefix('T')
                    .unwrap()
                    .split_once('.')
                    .unwrap_or((&id[1..], "000"));
                assert!(main.len() == 4 && sub.len() == 3);
                assert!(main.bytes().chain(sub.bytes()).all(|b| b.is_ascii_digit()));
            }
        }
        assert_eq!(
            techniques(&finding("system-tool-abuse", "Runs CertUtil.exe")),
            &["T1140", "T1105"]
        );
        assert_eq!(
            techniques(&finding("system-tool-abuse", "Runs InstallUtil.exe")),
            &["T1218.004"]
        );
        assert_eq!(
            techniques(&finding("system-tool-abuse", "Runs MSBuild.exe")),
            &["T1127.001"]
        );
        assert_eq!(
            techniques(&finding("system-tool-abuse", "Runs CMSTP.exe")),
            &["T1218.003"]
        );
        assert_eq!(
            techniques(&finding("system-change", "register-scheduledtask")),
            &["T1053.005"]
        );
    }
}
