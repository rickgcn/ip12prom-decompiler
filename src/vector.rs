//! Parsing and strict validation of the fixed IP12 firmware vector table.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::address::{ImageOffset, VirtualAddress};
use crate::image::{IP12_EXECUTION_BASE, IP12_EXECUTION_REGION, PromImage};

/// Number of fixed vector slots at the beginning of an IP12 PROM.
pub const VECTOR_SLOT_COUNT: usize = 64;
/// Size of one jump-and-delay-slot vector entry.
pub const VECTOR_SLOT_SIZE: u32 = 8;
/// Total vector table byte length.
pub const VECTOR_TABLE_SIZE: u32 = 512;

/// Errors found while validating the firmware vector table.
#[derive(Debug, Error)]
pub enum VectorError {
    /// A vector instruction is not a direct MIPS jump.
    #[error("vector {index} at {address} is not a direct jump: 0x{word:08x}")]
    InvalidJump {
        /// Zero-based vector index.
        index: usize,
        /// Vector instruction address.
        address: VirtualAddress,
        /// Observed instruction word.
        word: u32,
    },
    /// A vector delay slot is not the required no-op.
    #[error("vector {index} delay slot at {address} is not a no-op: 0x{word:08x}")]
    InvalidDelaySlot {
        /// Zero-based vector index.
        index: usize,
        /// Delay-slot address.
        address: VirtualAddress,
        /// Observed instruction word.
        word: u32,
    },
    /// A vector target does not point into the execution mapping.
    #[error("vector {index} target {target} is outside the IP12 PROM")]
    TargetOutsideProm {
        /// Zero-based vector index.
        index: usize,
        /// Computed MIPS jump target.
        target: VirtualAddress,
    },
    /// Canonical bytes could not be read at a vector offset.
    #[error(transparent)]
    Image(#[from] crate::image::ImageError),
}

/// One validated jump-and-delay-slot firmware vector.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VectorSlot {
    /// Zero-based vector index.
    pub index: usize,
    /// Address of the jump instruction.
    pub address: VirtualAddress,
    /// Canonical storage offset of the jump instruction.
    pub image_offset: ImageOffset,
    /// Direct jump target.
    pub target: VirtualAddress,
}

/// Fully validated fixed vector table.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VectorTable {
    /// All 64 vector slots in source order.
    pub slots: Vec<VectorSlot>,
    /// Deduplicated targets in ascending address order.
    pub unique_targets: Vec<VirtualAddress>,
}

impl VectorTable {
    /// Parses and validates the fixed vector table.
    ///
    /// # Errors
    ///
    /// Returns a [`VectorError`] when a vector is not a direct jump followed
    /// by a no-op, when its target is outside the PROM, or when its bytes
    /// cannot be read.
    pub fn parse(image: &PromImage) -> Result<Self, VectorError> {
        let mut slots = Vec::with_capacity(VECTOR_SLOT_COUNT);
        let mut unique_targets = BTreeSet::new();
        let mut offset_value = 0_u32;
        for index in 0..VECTOR_SLOT_COUNT {
            let offset = ImageOffset::new(offset_value);
            let address = IP12_EXECUTION_BASE.wrapping_add(offset_value);
            let jump = image.canonical().read_word(offset)?;
            if jump >> 26 != 2 {
                return Err(VectorError::InvalidJump {
                    index,
                    address,
                    word: jump,
                });
            }
            let delay_offset = ImageOffset::new(offset_value + 4);
            let delay = image.canonical().read_word(delay_offset)?;
            if delay != 0 {
                return Err(VectorError::InvalidDelaySlot {
                    index,
                    address: address.wrapping_add(4),
                    word: delay,
                });
            }
            let target = jump_target(address, jump);
            if image.resolve_in(IP12_EXECUTION_REGION, target).is_none() {
                return Err(VectorError::TargetOutsideProm { index, target });
            }
            unique_targets.insert(target);
            slots.push(VectorSlot {
                index,
                address,
                image_offset: offset,
                target,
            });
            offset_value += VECTOR_SLOT_SIZE;
        }
        Ok(Self {
            slots,
            unique_targets: unique_targets.into_iter().collect(),
        })
    }
}

fn jump_target(address: VirtualAddress, word: u32) -> VirtualAddress {
    let high = address.wrapping_add(4).value() & 0xf000_0000;
    VirtualAddress::new(high | ((word & 0x03ff_ffff) << 2))
}

#[cfg(test)]
mod tests {
    use super::{VECTOR_SLOT_COUNT, VECTOR_SLOT_SIZE, VectorError, VectorTable};
    use crate::image::{IP12_EXECUTION_BASE, IP12_PROM_SIZE, PromImage};

    fn encoded_raw(canonical: &[u8]) -> Vec<u8> {
        let (pairs, remainder) = canonical.as_chunks::<2>();
        assert!(remainder.is_empty());
        pairs
            .iter()
            .flat_map(|[first, second]| [*second, *first])
            .collect()
    }

    fn vector_image() -> PromImage {
        let mut canonical = vec![0_u8; IP12_PROM_SIZE];
        let target = IP12_EXECUTION_BASE.wrapping_add(0x200).value();
        let jump = (2_u32 << 26) | ((target >> 2) & 0x03ff_ffff);
        for index in 0..VECTOR_SLOT_COUNT {
            let offset = index * VECTOR_SLOT_SIZE as usize;
            canonical[offset..offset + 4].copy_from_slice(&jump.to_be_bytes());
        }
        PromImage::from_bytes(encoded_raw(&canonical)).unwrap()
    }

    #[test]
    fn validates_jump_and_nop_vectors() {
        let table = VectorTable::parse(&vector_image()).unwrap();
        assert_eq!(table.slots.len(), VECTOR_SLOT_COUNT);
        assert_eq!(
            table.unique_targets,
            [IP12_EXECUTION_BASE.wrapping_add(0x200)]
        );
    }

    #[test]
    fn rejects_non_jump_vectors() {
        let mut canonical = vector_image().canonical().bytes().to_vec();
        canonical[0..4].copy_from_slice(&0_u32.to_be_bytes());
        let image = PromImage::from_bytes(encoded_raw(&canonical)).unwrap();
        assert!(matches!(
            VectorTable::parse(&image).unwrap_err(),
            VectorError::InvalidJump { index: 0, .. }
        ));
    }
}
