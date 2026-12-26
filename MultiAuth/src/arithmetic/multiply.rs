use crate::tools::{
    auth_open::AuthOpen,
    messages::{AuthShare, AuthTriple, OpenTriple},
};
use bls12_381::Scalar;
use std::io;

// Tests supply an exact plaintext oracle. Network sessions always use AuthOpen.
pub(crate) trait Open {
    async fn open(
        &mut self,
        inputs: &[AuthShare],
        triples: &[OpenTriple],
    ) -> io::Result<Vec<Scalar>>;
}
impl Open for AuthOpen<'_> {
    async fn open(
        &mut self,
        inputs: &[AuthShare],
        triples: &[OpenTriple],
    ) -> io::Result<Vec<Scalar>> {
        self.open_slice(inputs, triples).await
    }
}

/// A server consumes each triple exactly once, including on an error.
pub(crate) struct Circuit<'a, O> {
    pub opener: &'a mut O,
    pub alpha: Scalar,
    pub products: std::vec::IntoIter<AuthTriple>,
    pub checks: std::vec::IntoIter<OpenTriple>,
}
impl<O: Open> Circuit<'_, O> {
    pub async fn open(&mut self, inputs: &[AuthShare]) -> io::Result<Vec<Scalar>> {
        if self.checks.len() < inputs.len() {
            return Err(io::Error::other("missing opening material"));
        }
        let checks: Vec<_> = self.checks.by_ref().take(inputs.len()).collect();
        self.opener.open(inputs, &checks).await
    }

    pub async fn multiply(
        &mut self,
        pairs: &[(AuthShare, AuthShare)],
    ) -> io::Result<Vec<AuthShare>> {
        if self.products.len() < pairs.len() {
            return Err(io::Error::other("missing Beaver triple"));
        }
        let triples: Vec<_> = self.products.by_ref().take(pairs.len()).collect();
        let masked: Vec<_> = pairs
            .iter()
            .zip(&triples)
            .flat_map(|((x, y), t)| [*x - t.a, *y - t.b])
            .collect();
        let opened = self.open(&masked).await?;
        Ok(triples
            .into_iter()
            .zip(opened.chunks_exact(2))
            .map(|(t, pair)| {
                let (d, e) = (pair[0], pair[1]);
                t.c + t.b * d + t.a * e + AuthShare::public(d * e, self.alpha)
            })
            .collect())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    pub struct Oracle(pub Scalar);
    impl Open for Oracle {
        async fn open(
            &mut self,
            inputs: &[AuthShare],
            triples: &[OpenTriple],
        ) -> io::Result<Vec<Scalar>> {
            assert_eq!(inputs.len(), triples.len());
            for x in inputs {
                assert_eq!(x.mac, x.value * self.0);
            }
            Ok(inputs.iter().map(|s| s.value).collect())
        }
    }
    impl Oracle {
        pub fn circuit(&mut self, gates: usize, opens: usize) -> Circuit<'_, Self> {
            let alpha = self.0;
            let secret = |x: u64| AuthShare::public(Scalar::from(x), alpha);
            let products = (0..gates)
                .map(|i| {
                    let a = i as u64 + 7;
                    let b = 3 * a;
                    AuthTriple {
                        a: secret(a),
                        b: secret(b),
                        c: secret(a * b),
                    }
                })
                .collect::<Vec<_>>()
                .into_iter();
            Circuit {
                opener: self,
                alpha,
                products,
                checks: vec![OpenTriple::default(); opens].into_iter(),
            }
        }
    }
}
