//! Offline interoperability check for synthetic fixtures only.
use MultiAuth::biometric::encoding::{LIMIT, encode};
use std::{fs, io};
fn main() -> io::Result<()> {
    for path in std::env::args_os().skip(1) {
        let v = encode(&fs::read(path)?)?;
        println!(
            "{}",
            serde_json::json!({"limit":LIMIT,"signed":v.as_slice()})
        );
    }
    Ok(())
}
