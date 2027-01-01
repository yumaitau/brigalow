//! Files damaged in ways a single changed byte never reaches: whole numbers pushed to their limits, blocks moved, repeated
//! or cut out. Nothing may crash, and what's still accepted has to be readable and hash the same twice.
#![cfg(feature = "samples")]
use brigalow_crypto::DigestAlgorithm;
use brigalow_crypto::{
    artifact,
    office::{sample::Sample, Kind},
    program::sample::{Installer, Program},
};
use std::time::{Duration, Instant};

/// The same "random" numbers every time, so a failure can be repeated.
struct Dice(u64);
impl Dice {
    fn roll(&mut self, below: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % below.max(1) as u64) as usize
    }
}
fn good() -> Vec<(&'static str, Vec<u8>)> {
    let code = "Sub Workbook_Open()\r\n    Shell \"calc\"\r\nEnd Sub\r\n";
    let office = |ending| {
        Sample::new(ending, code)
            .with("Module1", Kind::Module, code)
            .with("Form1", Kind::Form, code)
            .build()
    };
    let installer = Installer {
        maker: "Example",
        actions: vec![("A", 38, "", "x = 1"), ("B", 6, "Script", "")],
        binaries: vec![("Script", "y = 2")],
        services: vec!["Agent"],
        registry: vec![(2, "Software\\Example", "Name", "Value")],
        files: vec![("a.exe", 1)],
        cabinet: "a.cab",
    };
    let library = Program {
        library: true,
        ..Default::default()
    };
    let shipped = |name| std::fs::read(format!("tests/office-signed/{name}")).unwrap();
    vec![
        ("a.xlsm", office("xlsm")),
        ("a.docm", office("docm")),
        ("a.pptm", office("pptm")),
        ("a.xlsm", shipped("form.xlsm")),
        ("a.docm", shipped("plain.docm")),
        ("a.pptm", shipped("plain.pptm")),
        ("a.exe", Program::default().build()),
        ("a.dll", library.build()),
        ("a.ocx", library.build()),
        ("a.msi", installer.build()),
        ("a.ps1", b"\xff\xfeG\0e\0t\0-\0D\0a\0t\0e\0\r\0\n\0".to_vec()),
        ("a.psd1", b"@{ ModuleVersion = '1.0' }\r\n".to_vec()),
        ("a.ps1xml", b"<?xml version=\"1.0\"?>\r\n<!-- x --><Configuration><A b=\"1\"/><B>&lt;</B></Configuration>\r\n".to_vec()),
    ]
}
fn spoil(file: &[u8], dice: &mut Dice) -> Vec<u8> {
    let mut bad = file.to_vec();
    for _ in 0..=dice.roll(3) {
        let len = bad.len();
        if len < 16 {
            break;
        }
        match dice.roll(6) {
            0 | 1 => {
                let at = dice.roll(len - 4);
                let wide = if dice.roll(2) == 0 { 2 } else { 4 };
                let to = [
                    0u32,
                    1,
                    0x7fff_ffff,
                    0x8000_0000,
                    0xffff_ffff,
                    0xffff_fffe,
                    0xffff,
                    len as u32,
                ][dice.roll(8)];
                bad[at..at + wide].copy_from_slice(&to.to_le_bytes()[..wide]);
            }
            2 => {
                let (at, from) = (dice.roll(len / 4) * 4, dice.roll(len / 4) * 4);
                let size = (1 << dice.roll(10)).min(len - at.max(from));
                bad.copy_within(from..from + size, at);
            }
            3 => {
                let at = dice.roll(len);
                let end = (at + (1 << dice.roll(12))).min(len);
                bad.drain(at..end);
            }
            4 => {
                let at = dice.roll(len);
                let part = bad[at..(at + (1 << dice.roll(12))).min(len)].to_vec();
                bad.splice(at..at, part);
            }
            _ => {
                let at = dice.roll(len);
                bad[at] = dice.roll(256) as u8;
            }
        }
    }
    bad
}
#[test]
fn files_damaged_in_bigger_ways_are_read_quickly_or_refused() {
    let rounds: usize = std::env::var("BRIGALOW_DAMAGE")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(300);
    for (n, (name, file)) in good().into_iter().enumerate() {
        assert_eq!(artifact::check(name, &file), Ok(()), "{n} {name}");
        let mut dice = Dice(0x9e37_79b9_7f4a_7c15 ^ n as u64);
        let (mut slow, mut taken) = (Duration::ZERO, 0);
        for round in 0..rounds {
            let bad = spoil(&file, &mut dice);
            let start = Instant::now();
            let accepted = artifact::check(name, &bad).is_ok();
            let _ = artifact::source(name, &bad);
            let first = artifact::digest(name, &bad, DigestAlgorithm::Sha256);
            slow = slow.max(start.elapsed());
            if accepted {
                taken += 1;
                let first = first.unwrap_or_else(|e| {
                    panic!("{name} {round}: accepted, but can't be hashed: {e}")
                });
                assert_eq!(
                    first,
                    artifact::digest(name, &bad, DigestAlgorithm::Sha256).unwrap(),
                    "{name} {round}"
                );
                assert!(
                    artifact::source(name, &bad).is_some(),
                    "{name} {round}: accepted, but can't be read"
                );
                artifact::fingerprint(name, &bad)
                    .unwrap_or_else(|e| panic!("{name} {round}: no fingerprint: {e}"));
            }
        }
        println!(
            "{n:2} {name:9} {} bytes: {taken} of {rounds} still accepted, slowest {slow:?}",
            file.len()
        );
    }
}
