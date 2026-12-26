use crate::tools::messages::AuthShare;
use bls12_381::Scalar;
use std::ops::{Add, Mul, Sub};

impl AuthShare {
    pub fn public(value: Scalar, alpha: Scalar) -> Self {
        Self {
            value,
            mac: alpha * value,
        }
    }
}

impl Add for AuthShare {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self {
            value: self.value + rhs.value,
            mac: self.mac + rhs.mac,
        }
    }
}
impl Sub for AuthShare {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self {
            value: self.value - rhs.value,
            mac: self.mac - rhs.mac,
        }
    }
}
impl Mul<Scalar> for AuthShare {
    type Output = Self;
    fn mul(self, rhs: Scalar) -> Self {
        Self {
            value: self.value * rhs,
            mac: self.mac * rhs,
        }
    }
}
