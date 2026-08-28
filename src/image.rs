//! Raw byte-lane decoding and address mapping for IP12 PROM images.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::address::{
    ImageOffset, MappedRegion, PhysicalAddress, ProgramLocation, RegionId, VirtualAddress,
};

/// Required size of an IP12 PROM dump.
pub const IP12_PROM_SIZE: usize = 0x40000;
/// KSEG1 address at which the PROM executes after reset.
pub const IP12_EXECUTION_BASE: VirtualAddress = VirtualAddress::new(0xbfc0_0000);
/// Physical address of PROM storage.
pub const IP12_PHYSICAL_BASE: PhysicalAddress = PhysicalAddress::new(0x1fc0_0000);
/// Identifier of the KSEG1 execution mapping.
pub const IP12_EXECUTION_REGION: &str = "prom_kseg1";
/// Identifier of the physical alias mapping.
pub const IP12_PHYSICAL_REGION: &str = "prom_physical";

/// Errors raised while loading or mapping an IP12 PROM image.
#[derive(Debug, Error)]
pub enum ImageError {
    /// The input could not be read.
    #[error("failed to read PROM image {path}: {source}")]
    Read {
        /// Requested path.
        path: String,
        /// Underlying file-system error.
        source: std::io::Error,
    },
    /// The input size is not the fixed IP12 PROM size.
    #[error("IP12 PROM must be {expected} bytes, but input is {actual} bytes")]
    InvalidSize {
        /// Required size.
        expected: usize,
        /// Observed size.
        actual: usize,
    },
    /// The caller requested a word outside canonical storage.
    #[error("word at image offset {offset} is outside the PROM")]
    WordOutOfRange {
        /// Invalid byte offset.
        offset: ImageOffset,
    },
}

/// Device-layout bytes exactly as stored in a dump.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawImage {
    bytes: Vec<u8>,
}

impl RawImage {
    /// Creates a validated raw image.
    ///
    /// # Errors
    ///
    /// Returns [`ImageError::InvalidSize`] when the byte count is not the
    /// fixed IP12 PROM size.
    pub fn new(bytes: Vec<u8>) -> Result<Self, ImageError> {
        if bytes.len() != IP12_PROM_SIZE {
            return Err(ImageError::InvalidSize {
                expected: IP12_PROM_SIZE,
                actual: bytes.len(),
            });
        }
        Ok(Self { bytes })
    }

    /// Returns the device-layout bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Decodes the byte lanes into canonical big-endian MIPS order.
    #[must_use]
    pub fn decode(&self) -> CanonicalImage {
        CanonicalImage {
            bytes: swap_halfword_lanes(&self.bytes),
        }
    }
}

/// Canonical big-endian bytes consumed by the MIPS decoder and assembler.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalImage {
    bytes: Vec<u8>,
}

impl CanonicalImage {
    /// Creates validated canonical big-endian storage.
    ///
    /// # Errors
    ///
    /// Returns [`ImageError::InvalidSize`] when the byte count is not the
    /// fixed IP12 PROM size.
    pub fn new(bytes: Vec<u8>) -> Result<Self, ImageError> {
        if bytes.len() != IP12_PROM_SIZE {
            return Err(ImageError::InvalidSize {
                expected: IP12_PROM_SIZE,
                actual: bytes.len(),
            });
        }
        Ok(Self { bytes })
    }

    /// Returns the canonical bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Encodes canonical bytes back into the device byte-lane layout.
    #[must_use]
    pub fn encode(&self) -> RawImage {
        RawImage {
            bytes: swap_halfword_lanes(&self.bytes),
        }
    }

    /// Reads one big-endian instruction or data word.
    ///
    /// # Errors
    ///
    /// Returns [`ImageError::WordOutOfRange`] when four bytes are not
    /// available at `offset`.
    pub fn read_word(&self, offset: ImageOffset) -> Result<u32, ImageError> {
        let start = offset.as_usize();
        let bytes = self
            .bytes
            .get(start..start.saturating_add(4))
            .ok_or(ImageError::WordOutOfRange { offset })?;
        let word = <[u8; 4]>::try_from(bytes)
            .map(u32::from_be_bytes)
            .map_err(|_| ImageError::WordOutOfRange { offset })?;
        Ok(word)
    }
}

/// Complete input image with canonical bytes, hashes, and explicit mappings.
#[derive(Clone, Debug)]
pub struct PromImage {
    raw: RawImage,
    canonical: CanonicalImage,
    raw_sha256: String,
    canonical_sha256: String,
    mappings: Vec<MappedRegion>,
}

impl PromImage {
    /// Loads an IP12 PROM from disk without modifying the input.
    ///
    /// # Errors
    ///
    /// Returns [`ImageError::Read`] when the file cannot be read, or
    /// [`ImageError::InvalidSize`] when it is not a complete IP12 PROM.
    pub fn load(path: &Path) -> Result<Self, ImageError> {
        let bytes = fs::read(path).map_err(|source| ImageError::Read {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_bytes(bytes)
    }

    /// Creates an IP12 PROM from device-layout bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ImageError::InvalidSize`] when the byte count is not the
    /// fixed IP12 PROM size.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, ImageError> {
        let raw = RawImage::new(bytes)?;
        let canonical = raw.decode();
        let raw_sha256 = sha256_hex(raw.bytes());
        let canonical_sha256 = sha256_hex(canonical.bytes());
        let length = 0x0004_0000_u32;
        let mappings = vec![
            MappedRegion {
                id: RegionId::new(IP12_EXECUTION_REGION),
                name: "IP12 PROM KSEG1 execution mapping".to_owned(),
                storage_start: ImageOffset::new(0),
                length,
                execution_start: IP12_EXECUTION_BASE,
            },
            MappedRegion {
                id: RegionId::new(IP12_PHYSICAL_REGION),
                name: "IP12 PROM physical alias".to_owned(),
                storage_start: ImageOffset::new(0),
                length,
                execution_start: VirtualAddress::new(IP12_PHYSICAL_BASE.value()),
            },
        ];
        Ok(Self {
            raw,
            canonical,
            raw_sha256,
            canonical_sha256,
            mappings,
        })
    }

    /// Returns the unmodified device-layout image.
    #[must_use]
    pub const fn raw(&self) -> &RawImage {
        &self.raw
    }

    /// Returns the canonical big-endian image.
    #[must_use]
    pub const fn canonical(&self) -> &CanonicalImage {
        &self.canonical
    }

    /// Returns the SHA-256 hash of device-layout bytes.
    #[must_use]
    pub fn raw_sha256(&self) -> &str {
        &self.raw_sha256
    }

    /// Returns the SHA-256 hash of canonical bytes.
    #[must_use]
    pub fn canonical_sha256(&self) -> &str {
        &self.canonical_sha256
    }

    /// Returns every explicit address-space mapping.
    #[must_use]
    pub fn mappings(&self) -> &[MappedRegion] {
        &self.mappings
    }

    /// Resolves an address through the named mapping.
    #[must_use]
    pub fn resolve_in(&self, region_id: &str, address: VirtualAddress) -> Option<ProgramLocation> {
        self.mappings
            .iter()
            .find(|region| region.id.as_str() == region_id)?
            .resolve(address)
    }

    /// Converts a canonical offset through the named mapping.
    #[must_use]
    pub fn address_in(&self, region_id: &str, offset: ImageOffset) -> Option<VirtualAddress> {
        self.mappings
            .iter()
            .find(|region| region.id.as_str() == region_id)?
            .address_for(offset)
    }

    /// Normalizes a mapped physical, KSEG0, or KSEG1 PROM address to the
    /// execution mapping.
    #[must_use]
    pub fn execution_address(&self, address: VirtualAddress) -> Option<VirtualAddress> {
        if self.resolve_in(IP12_EXECUTION_REGION, address).is_some() {
            return Some(address);
        }
        let physical = Self::physical_address(address)?;
        let location =
            self.resolve_in(IP12_PHYSICAL_REGION, VirtualAddress::new(physical.value()))?;
        self.address_in(IP12_EXECUTION_REGION, location.image_offset)
    }

    /// Converts a KSEG0 or KSEG1 address to its physical address.
    #[must_use]
    pub const fn physical_address(address: VirtualAddress) -> Option<PhysicalAddress> {
        match address.value() {
            0x8000_0000..=0xbfff_ffff => Some(PhysicalAddress::new(address.value() & 0x1fff_ffff)),
            0x0000_0000..=0x1fff_ffff => Some(PhysicalAddress::new(address.value())),
            _ => None,
        }
    }
}

/// Summary of an input image used in deterministic artifacts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImageSummary {
    /// Device-layout byte count.
    pub size: usize,
    /// SHA-256 of device-layout bytes.
    pub raw_sha256: String,
    /// SHA-256 of canonical bytes.
    pub canonical_sha256: String,
    /// Explicit mappings for the canonical storage.
    pub mappings: Vec<MappedRegion>,
}

impl From<&PromImage> for ImageSummary {
    fn from(image: &PromImage) -> Self {
        Self {
            size: image.raw.bytes().len(),
            raw_sha256: image.raw_sha256.clone(),
            canonical_sha256: image.canonical_sha256.clone(),
            mappings: image.mappings.clone(),
        }
    }
}

fn swap_halfword_lanes(bytes: &[u8]) -> Vec<u8> {
    let mut swapped = Vec::with_capacity(bytes.len());
    let (pairs, remainder) = bytes.as_chunks::<2>();
    debug_assert!(remainder.is_empty());
    for [first, second] in pairs {
        swapped.extend_from_slice(&[*second, *first]);
    }
    swapped
}

/// Computes a lowercase SHA-256 digest for deterministic artifacts.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().fold(
        String::with_capacity(digest.len() * 2),
        |mut output, byte| {
            write!(output, "{byte:02x}").expect("writing to a String cannot fail");
            output
        },
    )
}

#[cfg(test)]
mod tests {
    use super::{IP12_PROM_SIZE, ImageError, PromImage, RawImage};
    use crate::address::VirtualAddress;

    #[test]
    fn byte_lane_transform_is_involutive() {
        let bytes: Vec<u8> = (0..IP12_PROM_SIZE)
            .map(|index| u8::try_from(index & 0xff).unwrap())
            .collect();
        let raw = RawImage::new(bytes.clone()).unwrap();
        assert_eq!(raw.decode().encode().bytes(), bytes);
    }

    #[test]
    fn invalid_size_is_rejected() {
        let error = PromImage::from_bytes(vec![0; 16]).unwrap_err();
        assert!(matches!(error, ImageError::InvalidSize { actual: 16, .. }));
    }

    #[test]
    fn mips_segments_map_to_physical_addresses() {
        assert_eq!(
            PromImage::physical_address(VirtualAddress::new(0xbfa0_0000))
                .unwrap()
                .value(),
            0x1fa0_0000
        );
    }

    #[test]
    fn prom_aliases_normalize_to_the_execution_mapping() {
        let image = PromImage::from_bytes(vec![0; IP12_PROM_SIZE]).unwrap();
        for alias in [0x1fc0_1234, 0x9fc0_1234, 0xbfc0_1234] {
            assert_eq!(
                image.execution_address(VirtualAddress::new(alias)),
                Some(VirtualAddress::new(0xbfc0_1234))
            );
        }
        assert_eq!(
            image.execution_address(VirtualAddress::new(0xbfc4_0000)),
            None
        );
    }
}
