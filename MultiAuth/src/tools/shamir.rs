use super::crypto::random_scalar;
use bls12_381::Scalar;
use ff::BatchInvert;

fn validate_threshold(t: usize, n: usize) -> Result<(), &'static str> {
    if t < 2 || t > n {
        return Err("expected 2 <= t <= n");
    }
    Ok(())
}

/// 返回向量的第 i-1 项对应服务器 i，编号从 1 开始。
pub fn share(secret: Scalar, t: usize, n: usize) -> Result<Vec<Scalar>, &'static str> {
    validate_threshold(t, n)?;
    let mut coefficients = Vec::with_capacity(t);
    coefficients.push(secret);
    coefficients.resize_with(t, random_scalar);

    // Horner 法，从最高次项开始求值。
    let shares = (1..=n).map(|id| {
        let x = Scalar::from(id as u64);
        coefficients[..t - 1]
            .iter()
            .rev()
            .fold(coefficients[t - 1], |acc, coefficient| {
                acc * x + coefficient
            })
    });
    Ok(shares.collect())
}

/// 同一有序参与者集合的所有重构操作可以复用这些系数。
pub struct Lagrange {
    weights: Vec<Scalar>,
}

impl Lagrange {
    pub fn new(ids: &[usize], t: usize, n: usize) -> Result<Self, &'static str> {
        validate_threshold(t, n)?;
        if ids.len() < t || ids.len() > n {
            return Err("expected between t and n participants");
        }
        if ids.iter().any(|&id| id == 0 || id > n) {
            return Err("party ID out of range");
        }

        let points: Vec<_> = ids.iter().map(|&id| Scalar::from(id as u64)).collect();
        let mut weights = Vec::with_capacity(points.len());
        let mut denominators = Vec::with_capacity(points.len());
        for (i, &x) in points.iter().enumerate() {
            let mut numerator = Scalar::one();
            let mut denominator = Scalar::one();
            for (j, &y) in points.iter().enumerate() {
                if i == j {
                    continue;
                }
                if x == y {
                    return Err("duplicate party ID");
                }
                numerator *= -y;
                denominator *= x - y;
            }
            weights.push(numerator);
            denominators.push(denominator);
        }

        // 所有分母只需一次有限域求逆。
        denominators.iter_mut().batch_invert();
        for (weight, inverse) in weights.iter_mut().zip(denominators) {
            *weight *= inverse;
        }
        Ok(Self { weights })
    }

    /// shares 必须与创建时传入的 ids 一一对应，顺序相同。
    pub fn recover(&self, shares: &[Scalar]) -> Result<Scalar, &'static str> {
        if shares.len() != self.weights.len() {
            return Err("share count does not match participant count");
        }
        Ok(self
            .weights
            .iter()
            .zip(shares)
            .map(|(weight, value)| weight * value)
            .sum())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_quorum_recovers_multiple_secrets() {
        for (t, n) in [(2, 3), (3, 5), (5, 8), (5, 10), (5, 5)] {
            let secret = random_scalar();
            let shares = share(secret, t, n).unwrap();
            let zeros = share(Scalar::zero(), t, n).unwrap();
            for mask in 1usize..(1 << n) {
                if mask.count_ones() as usize != t {
                    continue;
                }
                let ids: Vec<_> = (1..=n)
                    .rev()
                    .filter(|i| mask & (1 << (i - 1)) != 0)
                    .collect();
                let interpolation = Lagrange::new(&ids, t, n).unwrap();
                for (values, expected) in [(&shares, secret), (&zeros, Scalar::zero())] {
                    let selected: Vec<_> = ids.iter().map(|&i| values[i - 1]).collect();
                    assert_eq!(interpolation.recover(&selected), Ok(expected));
                }
            }
        }
    }

    #[test]
    fn rejects_invalid_parameters_and_mismatched_shares() {
        assert!(share(Scalar::one(), 1, 3).is_err());
        assert!(share(Scalar::one(), 4, 3).is_err());
        for ids in [[0, 1], [1, 1], [1, 4]] {
            assert!(Lagrange::new(&ids, 2, 3).is_err());
        }
        assert!(Lagrange::new(&[1, 2], 3, 5).is_err());
        let interpolation = Lagrange::new(&[1, 3], 2, 3).unwrap();
        assert!(interpolation.recover(&[Scalar::one()]).is_err());
    }
}
