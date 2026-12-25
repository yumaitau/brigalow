//! Prints what Brigalow puts on a block list for each file, for `scripts/windows/test_block_list.ps1`.
fn main() {
    for file in std::env::args().skip(1) {
        let content = std::fs::read(&file).expect("can't read the file");
        let hash = brigalow_crypto::artifact::fingerprint(&file, &content);
        let hash = hash.expect("Brigalow couldn't sign this file");
        println!("{}", hash.map(|b| format!("{b:02X}")).concat());
    }
}
