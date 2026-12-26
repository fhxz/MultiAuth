use super::auth_open::AuthOpen;
use super::crypto::{hash_to_field, random_nonzero_scalar, random_scalar};
use super::messages::{AuthShare, AuthTriple, Auxiliary, OpenTriple, Registration};
use super::shamir::share;
use bls12_381::Scalar;
use std::collections::VecDeque;
use std::io;

/// 一个实验用户对应一个客户端分发者。只在客户端保存完整 MAC 密钥。
pub struct Dealer {
    alpha: Scalar,
    t: usize,
    n: usize,
    next_index: u64,
}

impl Dealer {
    pub fn register(
        user_id: u64,
        question: &str,
        answer: &str,
        t: usize,
        n: usize,
    ) -> io::Result<(Self, Vec<Registration>)> {
        let dealer = Self {
            alpha: random_nonzero_scalar(),
            t,
            n,
            next_index: 1,
        };
        let alpha = dealer.split(dealer.alpha)?;
        let key = dealer.authenticated(hash_to_field(question, answer))?;
        let registrations = alpha
            .into_iter()
            .zip(key)
            .map(|(alpha, key)| Registration {
                user_id,
                alpha,
                key,
            })
            .collect();
        Ok((dealer, registrations))
    }

    fn split(&self, value: Scalar) -> io::Result<Vec<Scalar>> {
        share(value, self.t, self.n).map_err(io::Error::other)
    }

    fn authenticated(&self, value: Scalar) -> io::Result<Vec<AuthShare>> {
        let shares = self.split(value)?;
        let macs = self.split(self.alpha * value)?;
        Ok(shares
            .into_iter()
            .zip(macs)
            .map(|(value, mac)| AuthShare { value, mac })
            .collect())
    }

    /// 每次调用只产生一轮材料，返回向量的第 i-1 项发给服务器 i。
    pub fn prepare(&mut self) -> io::Result<Vec<Auxiliary>> {
        let u = self.authenticated(random_scalar())?;
        let r = self.authenticated(random_nonzero_scalar())?;
        let a = random_scalar();
        let b = random_scalar();
        let c = self.authenticated(a * b)?;
        let a = self.authenticated(a)?;
        let b = self.authenticated(b)?;
        let mut materials: Vec<_> = (0..self.n)
            .map(|i| Auxiliary {
                index: self.next_index,
                u: u[i],
                r: r[i],
                triple: AuthTriple {
                    a: a[i],
                    b: b[i],
                    c: c[i],
                },
                open_triples: [OpenTriple::default(); 3],
            })
            .collect();

        for slot in 0..3 {
            let x = random_scalar();
            let y = random_scalar();
            let products = self.split(x * y)?;
            let xs = self.split(x)?;
            let ys = self.split(y)?;
            for (i, material) in materials.iter_mut().enumerate() {
                material.open_triples[slot] = OpenTriple {
                    a: xs[i],
                    b: ys[i],
                    c: products[i],
                };
            }
        }
        self.next_index = self
            .next_index
            .checked_add(1)
            .ok_or_else(|| io::Error::other("material index exhausted"))?;
        Ok(materials)
    }
}

/// 每条客户端连接对应一个实验用户。断开连接后丢弃本次实验的全部份额。
pub struct ServerState {
    pub registration: Registration,
    pending: VecDeque<Auxiliary>,
    last_index: u64,
}

impl ServerState {
    pub fn new(registration: Registration) -> Self {
        Self {
            registration,
            pending: VecDeque::new(),
            last_index: 0,
        }
    }

    pub fn store(&mut self, material: Auxiliary) -> io::Result<()> {
        if self.last_index.checked_add(1) != Some(material.index) {
            return Err(io::Error::other("unexpected material index"));
        }
        self.last_index = material.index;
        self.pending.push_back(material);
        Ok(())
    }

    pub fn remaining(&self) -> usize {
        self.pending.len()
    }

    /// 领取即消耗，后续认证中止也不会退回队列。
    pub fn take(&mut self, index: u64) -> io::Result<Auxiliary> {
        if self.pending.front().map(|item| item.index) != Some(index) {
            return Err(io::Error::other("material unavailable or out of order"));
        }
        Ok(self.pending.pop_front().unwrap())
    }
}

/// 用本次会话独占的材料计算 r * (key - key')。校验失败向上传递错误。
pub async fn authenticate(
    opener: &mut AuthOpen<'_>,
    registration: &Registration,
    material: Auxiliary,
    epsilon: Scalar,
) -> io::Result<bool> {
    let alpha = registration.alpha;
    let submitted = AuthShare {
        value: material.u.value + epsilon,
        mac: material.u.mac + epsilon * alpha,
    };
    let [td, te, ts] = material.open_triples;
    let AuthTriple { a, b, c } = material.triple;
    let d_share = AuthShare {
        value: material.r.value - a.value,
        mac: material.r.mac - a.mac,
    };
    let e_share = AuthShare {
        value: registration.key.value - submitted.value - b.value,
        mac: registration.key.mac - submitted.mac - b.mac,
    };
    let [d, e] = opener.auth_open_batch([d_share, e_share], [td, te]).await?;
    let product = AuthShare {
        value: c.value + d * b.value + e * a.value + d * e,
        mac: c.mac + d * b.mac + e * a.mac + d * e * alpha,
    };
    Ok(opener.auth_open(product, ts).await? == Scalar::zero())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::shamir::Lagrange;

    #[test]
    fn distributed_frames_reconstruct_credentials_and_triples() {
        let (mut dealer, registrations) = Dealer::register(42, "城市", "北京", 3, 5).unwrap();
        let materials = dealer.prepare().unwrap();
        let ids = [5, 1, 3];
        let interpolation = Lagrange::new(&ids, 3, 5).unwrap();
        let recover = |values: [Scalar; 3]| interpolation.recover(&values).unwrap();
        let registrations =
            ids.map(|id| Registration::decode(&registrations[id - 1].encode()).unwrap());
        let materials = ids.map(|id| Auxiliary::decode(&materials[id - 1].encode()).unwrap());
        let alpha = recover(registrations.each_ref().map(|reg| reg.alpha));
        assert_ne!(alpha, Scalar::zero());
        let authenticated = |shares: [AuthShare; 3]| {
            let value = recover(shares.map(|s| s.value));
            assert_eq!(recover(shares.map(|s| s.mac)), alpha * value);
            value
        };
        assert_eq!(
            authenticated(registrations.each_ref().map(|reg| reg.key)),
            hash_to_field("城市", "北京")
        );
        let group = materials.each_ref();
        authenticated(group.map(|m| m.u));
        assert_ne!(authenticated(group.map(|m| m.r)), Scalar::zero());
        let a = authenticated(group.map(|m| m.triple.a));
        let b = authenticated(group.map(|m| m.triple.b));
        assert_eq!(authenticated(group.map(|m| m.triple.c)), a * b);
        for i in 0..3 {
            let triples = group.map(|m| m.open_triples[i]);
            let x = recover(triples.map(|triple| triple.a));
            let y = recover(triples.map(|triple| triple.b));
            assert_eq!(recover(triples.map(|triple| triple.c)), x * y);
        }
    }

    #[test]
    fn rejects_invalid_frames_and_reused_material() {
        let (mut dealer, mut registrations) = Dealer::register(1, "Q", "A", 2, 3).unwrap();
        let mut state = ServerState::new(registrations.remove(0));
        let first = dealer.prepare().unwrap().remove(0);
        let second = dealer.prepare().unwrap().remove(0);
        let mut frame = first.encode();
        assert!(
            state
                .store(Auxiliary::decode(&second.encode()).unwrap())
                .is_err()
        );
        state.store(first).unwrap();
        assert!(state.take(2).is_err());
        assert_eq!(state.take(1).unwrap().index, 1);
        assert!(state.take(1).is_err());
        assert!(state.store(Auxiliary::decode(&frame).unwrap()).is_err());
        state.store(second).unwrap();
        assert_eq!(state.remaining(), 1);
        frame[8..40].fill(0xff);
        assert!(Auxiliary::decode(&frame).is_err());
    }
}
