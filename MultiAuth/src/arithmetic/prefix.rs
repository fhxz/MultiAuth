use super::multiply::{Circuit, Open};
use crate::tools::messages::AuthShare;
use bls12_381::Scalar;
use ff::PrimeField;
use std::io;

pub const BITS: usize = Scalar::NUM_BITS as usize;
pub const LAYERS: usize = BITS.next_power_of_two().ilog2() as usize;
pub const GATES: usize = gate_count();

// Sklansky inclusive prefix network. At level l each output in the right
// half of a block is multiplied by the completed prefix of its left half.
// The last block may be short. Run the two comparisons in one batch.
const fn gate_count() -> usize {
    let mut i = 0;
    let mut gates = 0;
    while i < BITS {
        gates += 2 * i.count_ones() as usize;
        i += 1;
    }
    gates
}

pub(crate) async fn products<O: Open>(
    circuit: &mut Circuit<'_, O>,
    values: &mut [AuthShare],
) -> io::Result<()> {
    if values.len() != 2 * BITS {
        return Err(io::Error::other("wrong prefix width"));
    }
    for level in 0..LAYERS {
        let half = 1 << level;
        let mut targets = Vec::new();
        let mut pairs = Vec::new();
        for base in [0, BITS] {
            for i in 0..BITS {
                if i & half != 0 {
                    let left = (i & !(half - 1)) - 1;
                    targets.push(base + i);
                    pairs.push((values[base + left], values[base + i]));
                }
            }
        }
        let result = circuit.multiply(&pairs).await?;
        for (idx, share) in targets.into_iter().zip(result) {
            values[idx] = share;
        }
    }
    Ok(())
}
