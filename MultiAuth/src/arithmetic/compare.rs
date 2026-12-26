//! MultiAuth IV-C. Only m and the decision are opened outside multiplication.
use super::{
    multiply::{Circuit, Open},
    prefix::{self, BITS},
};
use crate::tools::messages::AuthShare;
use bls12_381::Scalar;
use std::io;

pub(crate) fn bit(bytes: &[u8; 32], j: usize) -> bool {
    bytes[j / 8] & (1 << (j % 8)) != 0
}

pub(crate) async fn compare<O: Open>(
    c: &mut Circuit<'_, O>,
    s: AuthShare,
    threshold: u64,
    r: AuthShare,
    r_bits: &[AuthShare],
) -> io::Result<bool> {
    if r_bits.len() != BITS {
        return Err(io::Error::other("wrong mask width"));
    }
    let m = c.open(&[s + r]).await?[0];
    let tau = Scalar::from(threshold);
    let public = [m.to_bytes(), (m - tau).to_bytes()];
    // Scalar's canonical encoding is little endian. Compare MSB first.
    let borrow = public[0].iter().rev().lt(tau.to_bytes().iter().rev());
    let one = AuthShare::public(Scalar::one(), c.alpha);
    let mut prefixes = Vec::with_capacity(BITS * 2);
    for bytes in &public {
        for j in (0..BITS).rev() {
            prefixes.push(if bit(bytes, j) {
                r_bits[j]
            } else {
                one - r_bits[j]
            });
        }
    }
    prefix::products(c, &mut prefixes).await?;
    let mut lt = [AuthShare::default(); 2];
    for (row, bits) in public.iter().enumerate() {
        let mut previous = one;
        for (pos, j) in (0..BITS).rev().enumerate() {
            let current = prefixes[row * BITS + pos];
            if !bit(bits, j) {
                lt[row] = lt[row] + (previous - current);
            }
            previous = current;
        }
    }
    let decision = lt[1] - lt[0] + if borrow { one } else { AuthShare::default() };
    let answer = c.open(&[decision]).await?[0];
    if answer == Scalar::one() {
        Ok(true)
    } else if answer == Scalar::zero() {
        Ok(false)
    } else {
        Err(io::Error::other("non-binary comparison result"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        arithmetic::{GATES, LAYERS, multiply::tests::Oracle},
        biometric::encoding::LIMIT,
        tools::crypto::random_scalar,
    };
    #[tokio::test]
    async fn comparison_boundaries_and_wrap() {
        assert_eq!((BITS, LAYERS, GATES), (255, 8, 2032));
        let alpha = Scalar::from(11u64);
        let auth = |v| AuthShare::public(v, alpha);
        for r in [
            Scalar::zero(),
            Scalar::one(),
            -Scalar::one(),
            -Scalar::from(LIMIT),
            random_scalar(),
        ] {
            let bits: Vec<_> = (0..BITS)
                .map(|j| auth(Scalar::from(bit(&r.to_bytes(), j) as u64)))
                .collect();
            for (s, ok) in [
                (0, true),
                (LIMIT - 1, true),
                (LIMIT, false),
                (LIMIT + 1, false),
                ((1 << 47) - 1, false),
            ] {
                let mut oracle = Oracle(alpha);
                let mut c = oracle.circuit(GATES, 2 * GATES + 2);
                assert_eq!(
                    compare(&mut c, auth(Scalar::from(s)), LIMIT, auth(r), &bits)
                        .await
                        .unwrap(),
                    ok
                );
                assert_eq!((c.products.len(), c.checks.len()), (0, 0));
            }
        }
    }
}
