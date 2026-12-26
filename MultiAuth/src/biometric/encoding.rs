//! MPCAuth bio-vector-encoding/v1. Never pass through binary floating point.
use bls12_381::Scalar;
use num_bigint::BigUint;
use serde_json::value::RawValue;
use std::io;

pub const DIM: usize = 128;
pub const SCALE: u64 = 1 << 16;
pub const LIMIT: u64 = (36 * SCALE * SCALE).div_ceil(100);
pub type Template = [i32; DIM];

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "expected 128 decimal coordinates strictly within (-8,8) before and after rounding",
    )
}

// The JSON parser validates the number grammar. Cap token size before allocating
// powers of ten. Very negative exponents always round to zero.
fn quantize(raw: &RawValue) -> io::Result<i32> {
    let text = raw.get();
    if text.len() > 256 {
        return Err(invalid());
    }
    let unsigned = text.strip_prefix('-').unwrap_or(text);
    let (mantissa, exp) = match unsigned.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i32>().map_err(|_| invalid())?),
        None => (unsigned, 0),
    };
    let (whole, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if whole.is_empty()
        || !whole
            .bytes()
            .chain(frac.bytes())
            .all(|v| v.is_ascii_digit())
    {
        return Err(invalid());
    }
    let mut num =
        BigUint::parse_bytes(format!("{whole}{frac}").as_bytes(), 10).ok_or_else(invalid)?;
    if num == BigUint::ZERO || exp < -270 {
        return Ok(0);
    }
    let shift = exp - frac.len() as i32;
    if shift > 0 {
        return Err(invalid());
    }
    let den = BigUint::from(10u32).pow((-shift) as u32);
    if num >= &den * 8u32 {
        return Err(invalid());
    }
    num *= SCALE;
    let mut value = i32::try_from(&num / &den).map_err(|_| invalid())?;
    let twice = (&num % &den) * 2u32;
    if twice > den || (twice == den && value % 2 == 1) {
        value += 1;
    }
    if value >= 8 * SCALE as i32 {
        return Err(invalid());
    }
    Ok(if text.starts_with('-') { -value } else { value })
}

pub fn encode(json: &[u8]) -> io::Result<Template> {
    let values: Vec<&RawValue> = serde_json::from_slice(json)?;
    if values.len() != DIM {
        return Err(invalid());
    }
    let mut encoded = [0; DIM];
    for (dst, v) in encoded.iter_mut().zip(values) {
        *dst = quantize(v)?;
    }
    Ok(encoded)
}

pub fn field(x: i32) -> Scalar {
    let magnitude = Scalar::from(x.unsigned_abs() as u64);
    if x < 0 { -magnitude } else { magnitude }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decimal_boundaries() {
        let q = |s: &str| quantize(serde_json::from_str(s).unwrap());
        assert_eq!(LIMIT, 1546188227);
        for (s, n) in [
            ("0.00000762939453125", 0),
            ("-0.00002288818359375", -2),
            ("0.00000762939453125000001", 1),
            ("-12e-2", -7864),
            ("7.99999", 524287),
            ("1e-9999", 0),
        ] {
            assert_eq!(q(s).unwrap(), n);
        }
        for s in [
            "8",
            "-8",
            "7.999999",
            "-7.999999",
            "true",
            "null",
            "\"1\"",
            "1e200000",
        ] {
            assert!(q(s).is_err());
        }
        assert!(encode(b"[1]").is_err());
        assert_eq!(field(-1) + field(1), Scalar::zero());
    }
}
