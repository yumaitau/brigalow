//! A list for App Control for Business, so Windows refuses signed files that nobody should use any more. It allows
//! everything else, so it can sit beside whatever policy a computer already has: Windows runs a file only if every
//! policy lets it.
use crate::intake::{kind, Kind};
use std::fmt::Write;
use uuid::Uuid;

pub struct Refused {
    pub name: String,
    /// The file's own hash, as Windows works it out, signed or not. It isn't what the signing key signs.
    pub hash: [u8; 32],
}
/// Which files a list can name. Windows doesn't look at Office files this way.
pub fn covers(name: &str) -> bool {
    kind(name) != Kind::Macros
}
fn text(value: &str) -> String {
    let mut out = String::new();
    for c in value.chars() {
        match c {
            '&' => out += "&amp;",
            '<' => out += "&lt;",
            '>' => out += "&gt;",
            '"' => out += "&quot;",
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}
/// `id` stays the same for an organisation, so a new list replaces the last one. `at` is in seconds, and a later one
/// gives a higher version, which Windows insists on.
pub fn policy(id: Uuid, at: i64, files: &[Refused]) -> String {
    let files: Vec<_> = files.iter().filter(|f| covers(&f.name)).collect();
    // Looking at scripts makes Windows restrict what's typed into PowerShell as well. A list without any doesn't need to.
    let scripts = files.iter().any(|f| kind(&f.name) == Kind::Script);
    let (mut rules, mut refs) = (String::new(), String::new());
    for (n, file) in files.iter().enumerate() {
        let hash: String = file.hash.iter().map(|b| format!("{b:02X}")).collect();
        let (n, name) = (n + 1, text(&file.name));
        let _ = writeln!(
            rules,
            "    <Deny ID=\"ID_DENY_B_{n}\" FriendlyName=\"{name}\" Hash=\"{hash}\" />"
        );
        let _ = writeln!(refs, "            <FileRuleRef RuleID=\"ID_DENY_B_{n}\" />");
    }
    let option = |name: &str| format!("    <Rule><Option>{name}</Option></Rule>\n");
    let mut options: String = [
        "Enabled:UMCI",
        "Enabled:Unsigned System Integrity Policy",
        "Enabled:Update Policy No Reboot",
        "Enabled:Advanced Boot Options Menu",
    ]
    .map(option)
    .concat();
    if !scripts {
        options += &option("Disabled:Script Enforcement");
    }
    let id = id.to_string().to_uppercase();
    let version = format!(
        "1.{}.{}.{}",
        at.div_euclid(86_400),
        at.rem_euclid(86_400) / 60,
        at.rem_euclid(60)
    );
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy" PolicyType="Base Policy">
  <VersionEx>{version}</VersionEx>
  <PlatformID>{{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}}</PlatformID>
  <Rules>
{options}  </Rules>
  <EKUs />
  <FileRules>
    <Allow ID="ID_ALLOW_B_1" FriendlyName="Everything else" FileName="*" />
    <Allow ID="ID_ALLOW_B_2" FriendlyName="Everything else" FileName="*" />
{rules}  </FileRules>
  <Signers />
  <SigningScenarios>
    <SigningScenario Value="131" ID="ID_SIGNINGSCENARIO_DRIVERS_1" FriendlyName="Drivers">
      <ProductSigners>
        <FileRulesRef>
            <FileRuleRef RuleID="ID_ALLOW_B_1" />
        </FileRulesRef>
      </ProductSigners>
    </SigningScenario>
    <SigningScenario Value="12" ID="ID_SIGNINGSCENARIO_WINDOWS" FriendlyName="Programs and scripts">
      <ProductSigners>
        <FileRulesRef>
            <FileRuleRef RuleID="ID_ALLOW_B_2" />
{refs}        </FileRulesRef>
      </ProductSigners>
    </SigningScenario>
  </SigningScenarios>
  <UpdatePolicySigners />
  <CiSigners />
  <HvciOptions>0</HvciOptions>
  <BasePolicyID>{{{id}}}</BasePolicyID>
  <PolicyID>{{{id}}}</PolicyID>
  <Settings>
    <Setting Provider="PolicyInfo" Key="Information" ValueName="Name">
      <Value><String>Brigalow block list</String></Value>
    </Setting>
  </Settings>
</SiPolicy>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn made(names: &[&str]) -> String {
        let files: Vec<_> = names
            .iter()
            .zip(1..)
            .map(|(name, n)| Refused {
                name: name.to_string(),
                hash: [n; 32],
            })
            .collect();
        policy(Uuid::from_u128(7), 1_798_200_000, &files)
    }
    /// `scripts/windows/test_block_list.ps1` gives these to real Windows, so they have to be what Brigalow makes.
    /// To change them on purpose, run this with BRIGALOW_WRITE_SAMPLES=1.
    #[test]
    fn windows_is_tested_with_the_list_we_make() {
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/../../scripts/windows/samples");
        for (file, names) in [
            (
                "block-list.xml",
                vec!["Script.ps1", "Tool.exe", "Setup.msi"],
            ),
            ("block-list-programs.xml", vec!["Tool.exe", "Setup.msi"]),
        ] {
            let path = format!("{folder}/{file}");
            if std::env::var_os("BRIGALOW_WRITE_SAMPLES").is_some() {
                std::fs::write(&path, made(&names)).unwrap();
            }
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                made(&names),
                "{file}"
            );
        }
    }
    #[test]
    fn a_list_names_only_what_it_can_stop() {
        let list = made(&["R&D \"<new>\".exe", "Budget.xlsm", "Get-Report.psm1"]);
        assert_eq!(list.matches("<Deny ").count(), 2);
        assert!(list.contains("R&amp;D &quot;&lt;new&gt;&quot;.exe") && !list.contains("Budget"));
        assert!(list.contains(&format!("Hash=\"{}\"", "01".repeat(32))));
        assert!(list.contains(&format!("Hash=\"{}\"", "03".repeat(32))));
        // Only a list with a script in it makes Windows look at scripts.
        assert!(!list.contains("Disabled:Script Enforcement"));
        assert!(made(&["Tool.exe"]).contains("Disabled:Script Enforcement"));
        // The same organisation's list replaces the last one, and a later one is always a higher version.
        assert_eq!(
            list.matches("{00000000-0000-0000-0000-000000000007}")
                .count(),
            2
        );
        let version = |at| {
            let list = policy(Uuid::nil(), at, &[]);
            let text = list.split("<VersionEx>").nth(1).unwrap();
            let text = text.split('<').next().unwrap();
            text.split('.')
                .map(|p| p.parse::<u16>().unwrap())
                .collect::<Vec<_>>()
        };
        let times = [
            0,
            59,
            60,
            86_399,
            86_400,
            1_798_200_000,
            1_798_200_001,
            5_000_000_000,
        ];
        for pair in times.windows(2) {
            assert!(version(pair[0]) < version(pair[1]), "{pair:?}");
        }
    }
}
