use super::encoding::DIM;
use crate::{
    arithmetic::multiply::{Circuit, Open},
    tools::messages::AuthShare,
};
use std::io;

pub(crate) struct InnerTriple {
    pub a: Vec<AuthShare>,
    pub b: Vec<AuthShare>,
    pub c: AuthShare,
}

pub(crate) async fn squared<O: Open>(
    c: &mut Circuit<'_, O>,
    z: &[AuthShare],
    triple: InnerTriple,
) -> io::Result<AuthShare> {
    if [z.len(), triple.a.len(), triple.b.len()] != [DIM; 3] {
        return Err(io::Error::other("wrong inner product dimension"));
    }
    let masked: Vec<_> = [&triple.a, &triple.b]
        .into_iter()
        .flat_map(|mask| z.iter().zip(mask).map(|(x, y)| *x - *y))
        .collect();
    let values = c.open(&masked).await?;
    let (d, e) = values.split_at(DIM);
    let mut s = triple.c;
    for j in 0..DIM {
        s = s + triple.b[j] * d[j] + triple.a[j] * e[j];
    }
    let public = d.iter().zip(e).map(|(x, y)| x * y).sum();
    Ok(s + AuthShare::public(public, c.alpha))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{arithmetic::multiply::tests::Oracle, biometric::encoding::field};
    use bls12_381::Scalar;
    #[tokio::test]
    async fn signed_distance_matches_reference() {
        let alpha = Scalar::from(17u64);
        let auth = |v| AuthShare::public(field(v), alpha);
        let coords: Vec<_> = (0..DIM as i32).map(|i| i * 12000 - 800000).collect();
        let z: Vec<_> = coords.iter().copied().map(auth).collect();
        let mut oracle = Oracle(alpha);
        let mut c = oracle.circuit(0, 2 * DIM);
        let triple = InnerTriple {
            a: vec![auth(7); DIM],
            b: vec![auth(-4); DIM],
            c: auth(-28 * DIM as i32),
        };
        let s = squared(&mut c, &z, triple).await.unwrap();
        let expected = Scalar::from(
            coords
                .iter()
                .map(|&i| (i as i64).pow(2) as u64)
                .sum::<u64>(),
        );
        assert_eq!((s.value, s.mac), (expected, expected * alpha));
        assert_eq!(c.checks.len(), 0);
    }
}
