//! Fixed-width frames. Big-endian user/index, 128-bit enrollment nonce,
//! then canonical little-endian field elements in dealer order.
use super::{distance::InnerTriple, encoding::DIM};
use crate::{
    arithmetic::{BITS, GATES},
    tools::{
        communication::decode_scalar,
        messages::{AuthShare, AuthTriple, OpenTriple},
    },
};
use bls12_381::Scalar;
use std::io;

pub const CHECKS: usize = 2 * DIM + 2 + 2 * GATES;
pub const HEADER: usize = 32;
pub type Tag = [u8; HEADER];
pub const REG_BYTES: usize = HEADER + 32 * (1 + 2 * DIM);
pub const PREP_BYTES: usize = HEADER + 32 * (2 * (3 * DIM + 1 + 1 + BITS + 3 * GATES) + 3 * CHECKS);

pub fn tag(user: u64, nonce: [u8; 16], index: u64) -> Tag {
    let mut result = [0; HEADER];
    result[..8].copy_from_slice(&user.to_be_bytes());
    result[8..24].copy_from_slice(&nonce);
    result[24..].copy_from_slice(&index.to_be_bytes());
    result
}

pub fn serialize(header: Tag, values: Vec<Scalar>) -> Vec<u8> {
    let mut output = Vec::with_capacity(HEADER + 32 * values.len());
    output.extend_from_slice(&header);
    for v in values {
        output.extend_from_slice(&v.to_bytes());
    }
    output
}

struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn scalar(&mut self) -> io::Result<Scalar> {
        let (bytes, rest) = self
            .0
            .split_first_chunk::<32>()
            .ok_or_else(|| io::Error::other("short biometric frame"))?;
        self.0 = rest;
        decode_scalar(bytes)
    }
    fn auth(&mut self) -> io::Result<AuthShare> {
        Ok(AuthShare {
            value: self.scalar()?,
            mac: self.scalar()?,
        })
    }
    fn vector(&mut self, n: usize) -> io::Result<Vec<AuthShare>> {
        (0..n).map(|_| self.auth()).collect()
    }
}

pub struct Enrollment {
    pub header: Tag,
    pub alpha: Scalar,
    pub template: Vec<AuthShare>,
}
impl Enrollment {
    pub fn decode(frame: &[u8]) -> io::Result<Self> {
        if frame.len() != REG_BYTES || frame[24..HEADER] != [0; 8] || frame[..8] == [0; 8] {
            return Err(io::Error::other("invalid enrollment"));
        }
        let mut reader = Reader(&frame[HEADER..]);
        Ok(Self {
            header: frame[..HEADER].try_into().unwrap(),
            alpha: reader.scalar()?,
            template: reader.vector(DIM)?,
        })
    }
}

pub struct Material {
    pub header: Tag,
    pub mask: Vec<AuthShare>,
    pub inner: InnerTriple,
    pub r: AuthShare,
    pub bits: Vec<AuthShare>,
    pub products: Vec<AuthTriple>,
    pub checks: Vec<OpenTriple>,
}
impl Material {
    fn decode(frame: &[u8]) -> io::Result<Self> {
        if frame.len() != PREP_BYTES {
            return Err(io::Error::other("invalid preparation frame"));
        }
        let mut data = Reader(&frame[HEADER..]);
        let header = frame[..HEADER].try_into().unwrap();
        let mask = data.vector(DIM)?;
        let inner = InnerTriple {
            a: data.vector(DIM)?,
            b: data.vector(DIM)?,
            c: data.auth()?,
        };
        let r = data.auth()?;
        let bits = data.vector(BITS)?;
        let mut products = Vec::with_capacity(GATES);
        for _ in 0..GATES {
            products.push(AuthTriple {
                a: data.auth()?,
                b: data.auth()?,
                c: data.auth()?,
            });
        }
        let mut checks = Vec::with_capacity(CHECKS);
        for _ in 0..CHECKS {
            checks.push(OpenTriple {
                a: data.scalar()?,
                b: data.scalar()?,
                c: data.scalar()?,
            });
        }
        if !data.0.is_empty() {
            return Err(io::Error::other("unused preparation data"));
        }
        Ok(Self {
            header,
            mask,
            inner,
            r,
            bits,
            products,
            checks,
        })
    }
}

/// One pending tuple per server. Reserve removes it before any online IO.
pub struct Store {
    pub enrollment: Enrollment,
    last: u64,
    pending: Option<Material>,
}
impl Store {
    pub fn new(enrollment: Enrollment) -> Self {
        Self {
            enrollment,
            last: 0,
            pending: None,
        }
    }
    pub fn store(&mut self, frame: &[u8]) -> io::Result<Tag> {
        let next = self
            .last
            .checked_add(1)
            .ok_or_else(|| io::Error::other("index exhausted"))?;
        if self.pending.is_some()
            || frame.len() != PREP_BYTES
            || frame[..24] != self.enrollment.header[..24]
            || frame[24..HEADER] != next.to_be_bytes()
        {
            return Err(io::Error::other(
                "replayed, mismatched or out-of-order preparation",
            ));
        }
        let material = Material::decode(frame)?;
        let header = material.header;
        self.pending = Some(material);
        self.last = next;
        Ok(header)
    }
    pub fn reserve(&mut self, request: Tag) -> io::Result<Material> {
        self.pending
            .take()
            .filter(|m| m.header == request)
            .ok_or_else(|| io::Error::other("unknown or consumed session"))
    }
}
