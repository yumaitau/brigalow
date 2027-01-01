//! AT-PRG-05. Installers made to take as long as possible to read, inside every limit on their size. Each would keep a processor
//! busy for that long, every time it was read.
#![cfg(feature = "samples")]
use brigalow_crypto::program::{self, ProgramError};
use msi::{Column, Insert, Package, PackageType, Value};
use std::{
    io::{Cursor, Write},
    time::{Duration, Instant},
};

struct Shape {
    kind: i32,
    actions: usize,
    parts: usize,
    values: usize,
    /// What every action says, kept once in the file.
    says: String,
    /// Or a different script for each.
    scripts: bool,
}
const SMALL: Shape = Shape {
    kind: 6,
    actions: 10,
    parts: 10,
    values: 10,
    says: String::new(),
    scripts: false,
};
/// Actions of one kind, each naming something different that isn't there, beside many parts and many values.
fn installer(shape: &Shape) -> Vec<u8> {
    let mut out = Package::create(PackageType::Installer, Cursor::new(vec![])).unwrap();
    out.create_table(
        "Property",
        vec![
            Column::build("Property").primary_key().id_string(72),
            Column::build("Value").string(0),
        ],
    )
    .unwrap();
    let rows = (0..shape.values).map(|i| vec![Value::from(format!("V{i:06}")), Value::from("x")]);
    out.insert_rows(Insert::into("Property").rows(rows.collect()))
        .unwrap();
    out.create_table(
        "CustomAction",
        vec![
            Column::build("Action").primary_key().id_string(72),
            Column::build("Type").int32(),
            Column::build("Source").nullable().string(72),
            Column::build("Target").nullable().string(0),
        ],
    )
    .unwrap();
    let rows = (0..shape.actions).map(|i| {
        let says = match shape.scripts {
            true => format!("x = {i}"),
            false => shape.says.clone(),
        };
        vec![
            Value::from(format!("A{i:06}")),
            Value::from(shape.kind),
            Value::from(format!("N{i:06}")),
            if says.is_empty() {
                Value::Null
            } else {
                Value::from(says)
            },
        ]
    });
    out.insert_rows(Insert::into("CustomAction").rows(rows.collect()))
        .unwrap();
    for i in 0..shape.parts {
        let mut part = out.write_stream(&format!("P{i:06}")).unwrap();
        part.write_all(b"x").unwrap();
    }
    out.into_inner().unwrap().into_inner()
}
/// The same file with its list of parts laid out as one long chain, so finding the last means walking past them all.
fn chained(mut file: Vec<u8>) -> Vec<u8> {
    let number = |f: &[u8], at: usize| u32::from_le_bytes(f[at..at + 4].try_into().unwrap());
    let size = 1usize << u16::from_le_bytes([file[30], file[31]]);
    let place = |sector: u32| (sector as usize + 1) * size;
    let next = |f: &[u8], sector: u32| {
        let table = number(f, 76 + sector as usize / (size / 4) * 4);
        number(f, place(table) + sector as usize % (size / 4) * 4)
    };
    let (mut entries, mut sector) = (vec![], number(&file, 48));
    while sector < 0xffff_fff0 {
        entries.extend((place(sector)..place(sector) + size).step_by(128));
        sector = next(&file, sector);
    }
    let mut all: Vec<(usize, Vec<u16>, usize)> = entries
        .iter()
        .enumerate()
        .skip(1)
        .filter(|(_, at)| file[**at + 66] != 0)
        .map(|(id, at)| {
            let units = u16::from_le_bytes([file[at + 64], file[at + 65]]) as usize / 2 - 1;
            let name = &file[*at..at + units * 2];
            let name = name
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c));
            (units, name.collect(), id)
        })
        .collect();
    all.sort();
    let mut put = |at: usize, value: usize| {
        file[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
    };
    put(entries[0] + 76, all[0].2);
    for (n, (_, _, id)) in all.iter().enumerate() {
        put(entries[*id] + 68, u32::MAX as usize);
        put(
            entries[*id] + 72,
            all.get(n + 1).map_or(u32::MAX as usize, |e| e.2),
        );
        put(entries[*id] + 76, u32::MAX as usize);
    }
    file
}
#[test]
fn an_installer_cant_make_reading_it_take_long() {
    let slow = |what: &str, file: &[u8]| {
        let start = Instant::now();
        program::check("a.msi", file).unwrap_or_else(|e| panic!("{what}: {e}"));
        let checked = start.elapsed();
        let listing = program::inspect("a.msi", file).unwrap();
        let took = start.elapsed();
        println!(
            "{what}: {} bytes, checked {checked:?}, all {took:?}",
            file.len()
        );
        // Before there were limits, missing parts alone took minutes. The time allowed is for a slow computer with other work.
        assert!(took < Duration::from_secs(60), "{what}: {took:?}");
        listing
    };
    let many = Shape {
        actions: 30_000,
        parts: 9_000,
        ..SMALL
    };
    slow("missing parts", &installer(&many));
    let many = Shape {
        kind: 54,
        actions: 20_000,
        values: 20_000,
        ..SMALL
    };
    slow("missing values", &installer(&many));
    let many = Shape {
        kind: 38,
        actions: 20_000,
        scripts: true,
        ..SMALL
    };
    let listing = slow("scripts", &installer(&many));
    // The lines are counted as they're added, and every part still starts where it says.
    let lines: Vec<&str> = listing.text.lines().collect();
    assert_eq!(listing.parts.len(), 20_001);
    for part in &listing.parts {
        assert_eq!(lines[part.line - 1], format!("===== {} =====", part.name));
    }
    let many = Shape {
        parts: 9_900,
        ..SMALL
    };
    slow("a chain", &chained(installer(&many)));
}
#[test]
fn an_installer_with_too_much_in_it_is_refused() {
    let refused = |file: &[u8]| {
        let start = Instant::now();
        assert_eq!(program::check("a.msi", file), Err(ProgramError::TooMuch));
        println!("{} bytes refused in {:?}", file.len(), start.elapsed());
    };
    let many = Shape {
        parts: 10_100,
        ..SMALL
    };
    refused(&installer(&many));
    refused(&chained(installer(&many)));
    // Version 1.85 accepted this one. Its signed copy still has to be put together each time someone downloads it.
    program::digest(
        "a.msi",
        &installer(&many),
        brigalow_crypto::DigestAlgorithm::Sha256,
    )
    .unwrap();
    // One text of 60 KB, used by 1,000 actions.
    let long = Shape {
        actions: 1_000,
        says: "x".repeat(60_000),
        ..SMALL
    };
    refused(&installer(&long));
}
