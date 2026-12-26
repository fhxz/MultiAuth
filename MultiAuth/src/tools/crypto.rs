use bls12_381::Scalar;
use ff::Field;
use rand_core::OsRng;
use sha2::{Digest, Sha256};

pub fn random_scalar() -> Scalar {
    Scalar::random(OsRng)
}

pub fn random_nonzero_scalar() -> Scalar {
    loop {
        let value = random_scalar();
        if value != Scalar::zero() {
            return value;
        }
    }
}

/// 对 UTF-8 问题和答案分别添加大端字节长度，避免拼接歧义。
pub fn hash_to_field(question: &str, answer: &str) -> Scalar {
    let mut hash = Sha256::new();
    hash.update(b"MultiAuth/credential/v1");
    for part in [question, answer] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }

    // SHA-256 摘要按大端整数解释，扩展为 Scalar 接口所需的小端表示。
    let mut digest = hash.finalize();
    digest.reverse();
    let mut wide = [0u8; 64];
    wide[..32].copy_from_slice(&digest);
    Scalar::from_bytes_wide(&wide)
}

/// opening_id 在一次会话中区分 d、e、s 等不同的重构操作。
pub fn commit(opening_id: u64, party_id: u64, z: Scalar, rho: Scalar) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"MultiAuth/open/v1")
        .chain_update(opening_id.to_be_bytes())
        .chain_update(party_id.to_be_bytes())
        .chain_update(z.to_bytes())
        .chain_update(rho.to_bytes())
        .finalize()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_encoding_preserves_boundaries() {
        assert_ne!(hash_to_field("ab", "c"), hash_to_field("a", "bc"));
        let credential = hash_to_field("城市", "北京");
        assert_eq!(credential, hash_to_field("城市", "北京"));
        assert_ne!(credential, hash_to_field("城市", "上海"));
        assert_eq!(
            Scalar::from_bytes(&credential.to_bytes()).unwrap(),
            credential
        );
    }

    #[test]
    fn commitment_binds_opening_and_party() {
        let z = random_nonzero_scalar();
        let rho = random_scalar();
        let digest = commit(1, 2, z, rho);
        assert_eq!(digest, commit(1, 2, z, rho));
        assert_ne!(digest, commit(2, 2, z, rho));
        assert_ne!(digest, commit(1, 3, z, rho));
        assert_ne!(digest, commit(1, 2, Scalar::zero(), rho));
        assert_ne!(digest, commit(1, 2, z, rho + Scalar::one()));
    }
}
