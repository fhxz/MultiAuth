use super::{
    distance,
    encoding::{DIM, LIMIT},
    messages::{Enrollment, Material},
    ms,
};
use crate::{
    arithmetic::{compare::compare, multiply::Circuit},
    tools::{auth_open::AuthOpen, messages::AuthShare},
};
use bls12_381::Scalar;
use std::{io, time::Instant};

pub struct Decision {
    pub accepted: bool,
    pub distance_ms: f64,
    pub comparison_ms: f64,
}

pub async fn authenticate(
    opener: &mut AuthOpen<'_>,
    enrollment: &Enrollment,
    material: Material,
    epsilon: &[Scalar],
) -> io::Result<Decision> {
    let start = Instant::now();
    if epsilon.len() != DIM {
        return Err(io::Error::other("invalid masked template"));
    }
    let alpha = enrollment.alpha;
    let z: Vec<_> = (0..DIM)
        .map(|i| enrollment.template[i] - (material.mask[i] + AuthShare::public(epsilon[i], alpha)))
        .collect();
    let mut circuit = Circuit {
        opener,
        alpha,
        products: material.products.into_iter(),
        checks: material.checks.into_iter(),
    };
    let s = distance::squared(&mut circuit, &z, material.inner).await?;
    let distance_ms = ms(start);
    let start = Instant::now();
    let accepted = compare(&mut circuit, s, LIMIT, material.r, &material.bits).await?;
    if circuit.products.len() != 0 || circuit.checks.len() != 0 {
        return Err(io::Error::other("incomplete comparison circuit"));
    }
    Ok(Decision {
        accepted,
        distance_ms,
        comparison_ms: ms(start),
    })
}
