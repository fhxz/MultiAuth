mod distance;
pub mod encoding;
mod messages;
mod preparation;
pub use messages::{CHECKS, PREP_BYTES, REG_BYTES};
mod authentication;
pub mod client;
pub mod server;
use crate::tools::communication::Params;
use std::{io, time::Instant};

fn participants(p: &Params) -> io::Result<usize> {
    if std::env::var_os("MULTIAUTH_CERT_DIR").is_none() {
        return Err(io::Error::other("biometrics requires MULTIAUTH_CERT_DIR"));
    }
    match std::env::var("MULTIAUTH_BIO_MODE").as_deref() {
        Ok("all") | Err(std::env::VarError::NotPresent) => Ok(p.n),
        Ok("threshold") => Ok(p.t),
        _ => Err(io::Error::other("expected all or threshold participation")),
    }
}

fn ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.
}
