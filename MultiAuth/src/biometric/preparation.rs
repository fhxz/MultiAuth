use super::{
    encoding::{DIM, Template, field},
    messages::{CHECKS, HEADER, PREP_BYTES, REG_BYTES, Tag, tag},
};
use crate::{
    arithmetic::{BITS, GATES, compare::bit},
    tools::{
        crypto::{random_nonzero_scalar, random_scalar},
        shamir::share,
    },
};
use bls12_381::Scalar;
use rand_core::{OsRng, RngCore};
use std::io;

pub struct Dealer {
    t: usize,
    n: usize,
    alpha: Scalar,
    user: u64,
    nonce: [u8; 16],
    index: u64,
}

pub type Columns = Vec<Vec<Scalar>>;
impl Dealer {
    pub fn new(t: usize, n: usize, user: u64) -> io::Result<Self> {
        if t < 2 || t > n || user == 0 {
            return Err(io::Error::other("invalid biometric parameters"));
        }
        let mut nonce = [0; 16];
        OsRng.fill_bytes(&mut nonce);
        Ok(Self {
            t,
            n,
            alpha: random_nonzero_scalar(),
            user,
            nonce,
            index: 0,
        })
    }
    fn columns(&self, width: usize) -> Columns {
        (0..self.n)
            .map(|_| Vec::with_capacity((width - HEADER) / 32))
            .collect()
    }
    fn split(&self, columns: &mut Columns, x: Scalar) -> io::Result<()> {
        for (server, v) in columns
            .iter_mut()
            .zip(share(x, self.t, self.n).map_err(io::Error::other)?)
        {
            server.push(v);
        }
        Ok(())
    }
    fn auth(&self, columns: &mut Columns, x: Scalar) -> io::Result<()> {
        self.split(columns, x)?;
        self.split(columns, x * self.alpha)
    }
    pub fn register(&self, template: &Template) -> io::Result<(Tag, Columns)> {
        let mut columns = self.columns(REG_BYTES);
        self.split(&mut columns, self.alpha)?;
        for &x in template {
            self.auth(&mut columns, field(x))?;
        }
        Ok((tag(self.user, self.nonce, 0), columns))
    }
    pub fn prepare(&mut self) -> io::Result<(Tag, Columns)> {
        self.index = self
            .index
            .checked_add(1)
            .ok_or_else(|| io::Error::other("material ID exhausted"))?;
        let mut columns = self.columns(PREP_BYTES);
        for _ in 0..DIM {
            self.auth(&mut columns, random_scalar())?;
        }
        let a: [Scalar; DIM] = std::array::from_fn(|_| random_scalar());
        for x in a {
            self.auth(&mut columns, x)?;
        }
        let mut dot = Scalar::zero();
        for x in a {
            let y = random_scalar();
            self.auth(&mut columns, y)?;
            dot += x * y;
        }
        self.auth(&mut columns, dot)?;
        let r = random_scalar();
        self.auth(&mut columns, r)?;
        let bytes = r.to_bytes();
        for j in 0..BITS {
            self.auth(&mut columns, Scalar::from(bit(&bytes, j) as u64))?;
        }
        for _ in 0..GATES {
            let (x, y) = (random_scalar(), random_scalar());
            for v in [x, y, x * y] {
                self.auth(&mut columns, v)?;
            }
        }
        for _ in 0..CHECKS {
            let (x, y) = (random_scalar(), random_scalar());
            for v in [x, y, x * y] {
                self.split(&mut columns, v)?;
            }
        }
        Ok((tag(self.user, self.nonce, self.index), columns))
    }
}

#[cfg(test)]
mod tests {
    use super::super::messages::{Enrollment, Store, serialize};
    use super::*;
    use crate::tools::shamir::Lagrange;

    #[test]
    fn wire_roundtrip_and_one_use() {
        let mut dealer = Dealer::new(2, 3, 9).unwrap();
        let (reg, registration) = dealer.register(&[-37; DIM]).unwrap();
        let (id, frames) = dealer.prepare().unwrap();
        let mut all = Vec::new();
        for (row, values) in registration.into_iter().zip(frames) {
            let mut store = Store::new(Enrollment::decode(&serialize(reg, row)).unwrap());
            let mut data = serialize(id, values);
            assert_eq!(data.len(), PREP_BYTES);
            assert!(store.store(&data[1..]).is_err());
            data[8] ^= 1;
            assert!(store.store(&data).is_err());
            data[8] ^= 1;
            store.store(&data).unwrap();
            assert!(store.store(&data).is_err());
            let material = store.reserve(id).unwrap();
            assert!(store.reserve(id).is_err());
            assert!(store.store(&data).is_err());
            all.push(material);
        }
        let interp = Lagrange::new(&[1, 2, 3], 2, 3).unwrap();
        let recover = |f: &dyn Fn(&super::super::messages::Material) -> Scalar| {
            interp
                .recover(&all.iter().map(f).collect::<Vec<_>>())
                .unwrap()
        };
        let r = recover(&|m| m.r.value);
        assert_eq!(r * dealer.alpha, recover(&|m| m.r.mac));
        for j in 0..BITS {
            assert_eq!(
                recover(&|m| m.bits[j].value),
                Scalar::from(bit(&r.to_bytes(), j) as u64)
            );
        }
        let dot: Scalar = (0..DIM)
            .map(|j| recover(&|m| m.inner.a[j].value) * recover(&|m| m.inner.b[j].value))
            .sum();
        assert_eq!(dot, recover(&|m| m.inner.c.value));
        for i in 0..GATES {
            assert_eq!(
                recover(&|m| m.products[i].a.value) * recover(&|m| m.products[i].b.value),
                recover(&|m| m.products[i].c.value)
            );
        }
        for i in 0..CHECKS {
            assert_eq!(
                recover(&|m| m.checks[i].a) * recover(&|m| m.checks[i].b),
                recover(&|m| m.checks[i].c)
            );
        }
    }
}
