use super::communication::decode_scalar;
use bls12_381::Scalar;
use std::io;

#[derive(Clone, Copy, Default)]
pub struct AuthShare {
    pub value: Scalar,
    pub mac: Scalar,
}

#[derive(Clone, Copy, Default)]
pub struct AuthTriple {
    pub a: AuthShare,
    pub b: AuthShare,
    pub c: AuthShare,
}

#[derive(Clone, Copy, Default)]
pub struct OpenTriple {
    pub a: Scalar,
    pub b: Scalar,
    pub c: Scalar,
}

pub struct Registration {
    pub user_id: u64,
    pub alpha: Scalar,
    pub key: AuthShare,
}

pub struct Auxiliary {
    pub index: u64,
    pub u: AuthShare,
    pub r: AuthShare,
    pub triple: AuthTriple,
    // 固定顺序：d、e、s，各使用一组独立的普通三元组。
    pub open_triples: [OpenTriple; 3],
}

// 每帧开头 8 字节为大端用户编号或材料编号，之后为规范小端域元素。
pub const REG_BYTES: usize = 8 + 3 * 32;
pub const PREP_BATCH: usize = 32;
pub const AUX_BYTES: usize = 8 + 19 * 32;

fn encode<const N: usize>(id: u64, values: &[Scalar]) -> [u8; N] {
    let mut frame = [0; N];
    frame[..8].copy_from_slice(&id.to_be_bytes());
    assert_eq!(N, 8 + values.len() * 32);
    for (chunk, value) in frame[8..].chunks_exact_mut(32).zip(values) {
        chunk.copy_from_slice(&value.to_bytes());
    }
    frame
}

fn decode<const N: usize>(frame: &[u8]) -> io::Result<(u64, [Scalar; N])> {
    if frame.len() != 8 + N * 32 {
        return Err(io::Error::other("incorrect frame size"));
    }
    let id = u64::from_be_bytes(frame[..8].try_into().unwrap());
    let mut values = [Scalar::zero(); N];
    for (chunk, value) in frame[8..].chunks_exact(32).zip(&mut values) {
        *value = decode_scalar(chunk.try_into().unwrap())?;
    }
    Ok((id, values))
}

impl Registration {
    pub fn encode(&self) -> [u8; REG_BYTES] {
        encode(self.user_id, &[self.alpha, self.key.value, self.key.mac])
    }

    pub fn decode(frame: &[u8; REG_BYTES]) -> io::Result<Self> {
        let (user_id, [alpha, value, mac]) = decode(frame)?;
        Ok(Self {
            user_id,
            alpha,
            key: AuthShare { value, mac },
        })
    }
}

impl Auxiliary {
    pub fn encode(&self) -> [u8; AUX_BYTES] {
        let mut values = [Scalar::zero(); 19];
        let authenticated = [self.u, self.r, self.triple.a, self.triple.b, self.triple.c];
        for (pair, share) in values[..10].chunks_exact_mut(2).zip(authenticated) {
            pair.copy_from_slice(&[share.value, share.mac]);
        }
        for (chunk, triple) in values[10..].chunks_exact_mut(3).zip(self.open_triples) {
            chunk.copy_from_slice(&[triple.a, triple.b, triple.c]);
        }
        encode(self.index, &values)
    }

    pub fn decode(frame: &[u8; AUX_BYTES]) -> io::Result<Self> {
        let (index, values) = decode::<19>(frame)?;
        let auth = |offset: usize| AuthShare {
            value: values[offset],
            mac: values[offset + 1],
        };
        let open_triples = std::array::from_fn(|i| {
            let offset = 10 + 3 * i;
            OpenTriple {
                a: values[offset],
                b: values[offset + 1],
                c: values[offset + 2],
            }
        });
        Ok(Self {
            index,
            u: auth(0),
            r: auth(2),
            triple: AuthTriple {
                a: auth(4),
                b: auth(6),
                c: auth(8),
            },
            open_triples,
        })
    }
}
