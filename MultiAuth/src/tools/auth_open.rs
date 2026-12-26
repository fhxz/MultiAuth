//! 论文 IV-B。每批认证重构执行四轮，参与集合在同一连接会话内固定。
use super::communication::{Link, Links, Params, decode_scalar};
use super::crypto::{commit, random_scalar};
use super::messages::{AuthShare, OpenTriple};
use super::metrics::Phase;
use super::shamir::Lagrange;
use bls12_381::Scalar;
use futures_util::future::try_join_all;
use sha2::{Digest, Sha256};
use std::io;
use std::time::Instant;

pub struct AuthOpen<'a> {
    id: usize,
    alpha: Scalar,
    peers: Vec<(usize, &'a mut Link)>,
    interpolation: Lagrange,
    next_opening: u64,
    transcript: Option<Sha256>,
    pub control_bytes: u64,
    pub batches: u64,
    column: Vec<Scalar>,
    pub batch: Phase,
    pub single: Phase,
    pub batch_bytes: u64,
    pub single_bytes: u64,
}

impl<'a> AuthOpen<'a> {
    pub fn new(
        params: &Params,
        links: &'a mut Links,
        ids: &[usize],
        alpha: Scalar,
    ) -> io::Result<Self> {
        if !(params.t..=params.n).contains(&ids.len()) || !ids.contains(&params.id) {
            return Err(io::Error::other(
                "expected t..=n participants including self",
            ));
        }
        let peers: Vec<_> = links
            .iter_mut()
            .filter(|(id, _)| ids.contains(id))
            .map(|(&id, link)| (id, link))
            .collect();
        if peers.len() + 1 != ids.len() {
            return Err(io::Error::other("missing or duplicate participant"));
        }
        // 每轮先放自己的份额，再按连接顺序放对端份额。
        let order: Vec<_> = std::iter::once(params.id)
            .chain(peers.iter().map(|(id, _)| *id))
            .collect();
        let interpolation = Lagrange::new(&order, params.t, params.n).map_err(io::Error::other)?;
        Ok(Self {
            id: params.id,
            alpha,
            peers,
            interpolation,
            next_opening: 1,
            transcript: None,
            control_bytes: 0,
            batches: 0,
            column: Vec::with_capacity(ids.len()),
            batch: Phase::default(),
            single: Phase::default(),
            batch_bytes: 0,
            single_bytes: 0,
        })
    }

    pub fn peer_sent(&self) -> u64 {
        self.peers.iter().map(|(_, link)| link.traffic().0).sum()
    }

    /// Bind the active nodes to the same session before releasing any masks.
    /// The original QA protocol keeps its four exchanges. Biometrics additionally
    /// checks that every server saw the same transcript before returning a batch.
    pub async fn begin_session(&mut self, context: &[u8]) -> io::Result<()> {
        let hash = Sha256::new()
            .chain_update(b"MultiAuth/bio/v1")
            .chain_update(context);
        let digest = hash.clone().finalize().into();
        self.agree(digest).await?;
        self.transcript = Some(hash);
        Ok(())
    }

    async fn agree(&mut self, digest: [u8; 32]) -> io::Result<()> {
        let seen = try_join_all(self.peers.iter_mut().map(|(_, link)| async move {
            let mut other = [0; 32];
            link.exchange(&digest, &mut other).await?;
            Ok::<_, io::Error>(other)
        }))
        .await?;
        self.control_bytes += 32 * self.peers.len() as u64;
        if seen.iter().any(|v| v != &digest) {
            return Err(io::Error::other("server transcript mismatch"));
        }
        Ok(())
    }

    async fn round<const W: usize>(&mut self, frame: &[[u8; W]]) -> io::Result<Vec<Vec<[u8; W]>>> {
        let n = frame.len();
        let (phase, bytes) = if n == 1 {
            (&mut self.single, &mut self.single_bytes)
        } else {
            (&mut self.batch, &mut self.batch_bytes)
        };
        *bytes += (W * n * self.peers.len()) as u64;
        let replies = phase
            .exchange(try_join_all(self.peers.iter_mut().map(
                |(_, link)| async move {
                    let mut reply = vec![[0; W]; n];
                    link.exchange(frame.as_flattened(), reply.as_flattened_mut())
                        .await?;
                    Ok::<_, io::Error>(reply)
                },
            )))
            .await?;
        if let Some(hash) = &mut self.transcript {
            // Include self at the correct position regardless of the local ID.
            let mut frames: Vec<_> = self
                .peers
                .iter()
                .zip(&replies)
                .map(|((id, _), row)| (*id, row.as_flattened()))
                .collect();
            frames.push((self.id, frame.as_flattened()));
            frames.sort_unstable_by_key(|x| x.0);
            hash.update((W as u64).to_be_bytes());
            hash.update((n as u64).to_be_bytes());
            for (id, row) in frames {
                hash.update((id as u64).to_be_bytes());
                hash.update(row);
            }
        }
        Ok(replies)
    }

    async fn reconstruct(&mut self, local: Vec<Scalar>) -> io::Result<Vec<Scalar>> {
        let frames: Vec<_> = local.iter().map(Scalar::to_bytes).collect();
        let replies = self.round(&frames).await?;
        local
            .into_iter()
            .enumerate()
            .map(|(i, value)| {
                self.column.clear();
                self.column.push(value);
                for row in &replies {
                    self.column.push(decode_scalar(&row[i])?);
                }
                self.interpolation
                    .recover(&self.column)
                    .map_err(io::Error::other)
            })
            .collect()
    }

    pub async fn auth_open(&mut self, input: AuthShare, triple: OpenTriple) -> io::Result<Scalar> {
        let [value] = self.auth_open_batch([input], [triple]).await?;
        Ok(value)
    }

    pub async fn auth_open_batch<const N: usize>(
        &mut self,
        inputs: [AuthShare; N],
        triples: [OpenTriple; N],
    ) -> io::Result<[Scalar; N]> {
        self.open_slice(&inputs, &triples)
            .await?
            .try_into()
            .map_err(|_| io::Error::other("incorrect opening count"))
    }

    pub async fn open_slice(
        &mut self,
        inputs: &[AuthShare],
        triples: &[OpenTriple],
    ) -> io::Result<Vec<Scalar>> {
        let n = inputs.len();
        if n == 0 || triples.len() != n {
            return Err(io::Error::other("invalid AuthOpen batch"));
        }
        let start = Instant::now();
        let first = self.next_opening;
        self.next_opening = first
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::other("opening ID exhausted"))?;
        let opened = self
            .reconstruct(inputs.iter().map(|x| x.value).collect())
            .await?;
        let sigma = self
            .reconstruct(
                (0..n)
                    .map(|i| opened[i] * self.alpha - inputs[i].mac - triples[i].a)
                    .collect(),
            )
            .await?;
        let mut values = Vec::with_capacity(n);
        let mut commitments = Vec::with_capacity(n);
        let mut reveal = Vec::with_capacity(n);
        for i in 0..n {
            let z = sigma[i] * triples[i].b + triples[i].c;
            let rho = random_scalar();
            values.push(z);
            commitments.push(commit(first + i as u64, self.id as u64, z, rho));
            let mut pair = [0; 64];
            pair[..32].copy_from_slice(&z.to_bytes());
            pair[32..].copy_from_slice(&rho.to_bytes());
            reveal.push(pair);
        }
        let received = self.round(&commitments).await?;
        let replies = self.round(&reveal).await?;
        for (i, value) in values.into_iter().enumerate() {
            self.column.clear();
            self.column.push(value);
            for (j, (peer, _)) in self.peers.iter().enumerate() {
                self.column.push(verify_reveal(
                    first + i as u64,
                    *peer,
                    &received[j][i],
                    &replies[j][i],
                )?);
            }
            verify_mac(&self.interpolation, &self.column)?;
        }
        if let Some(hash) = &self.transcript {
            self.agree(hash.clone().finalize().into()).await?;
        }
        self.batches += 1;
        if n == 1 {
            self.single.elapsed += start.elapsed();
        } else {
            self.batch.elapsed += start.elapsed();
        }
        Ok(opened)
    }
}

fn verify_reveal(
    opening: u64,
    peer: usize,
    expected: &[u8; 32],
    pair: &[u8; 64],
) -> io::Result<Scalar> {
    let z = decode_scalar(pair[..32].try_into().unwrap())?;
    let rho = decode_scalar(pair[32..].try_into().unwrap())?;
    if commit(opening, peer as u64, z, rho) != *expected {
        return Err(io::Error::other("AuthOpen commitment check failed"));
    }
    Ok(z)
}

fn verify_mac(interpolation: &Lagrange, shares: &[Scalar]) -> io::Result<()> {
    if interpolation.recover(shares).map_err(io::Error::other)? != Scalar::zero() {
        return Err(io::Error::other("AuthOpen MAC check failed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reveal_must_match_commitment_and_coordinate() {
        let mut pair = [0; 64];
        pair[..32].copy_from_slice(&Scalar::one().to_bytes());
        let expected = commit(7, 3, Scalar::one(), Scalar::zero());
        assert_eq!(
            verify_reveal(7, 3, &expected, &pair).unwrap(),
            Scalar::one()
        );
        assert!(verify_reveal(8, 3, &expected, &pair).is_err());
        assert!(verify_reveal(7, 1, &expected, &pair).is_err());
        pair[32] = 1;
        assert!(verify_reveal(7, 3, &expected, &pair).is_err());
        pair[..32].fill(0xff);
        assert!(verify_reveal(7, 3, &expected, &pair).is_err());
    }

    #[test]
    fn mac_check_requires_zero_after_interpolation() {
        let ids = [5, 1, 3];
        let interpolation = Lagrange::new(&ids, 3, 5).unwrap();
        let shares = ids.map(|id| Scalar::from(id as u64).square());
        assert!(verify_mac(&interpolation, &shares).is_ok());
        let nonzero = shares.map(|value| value + Scalar::one());
        assert!(verify_mac(&interpolation, &nonzero).is_err());
    }
}
