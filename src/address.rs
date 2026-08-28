//! Address and mapped-region types used by the analysis pipeline.

use std::fmt;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// An offset into canonical PROM storage.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ImageOffset(u32);

impl ImageOffset {
    /// Creates an image offset from a byte count.
    #[must_use]
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// Returns the underlying byte count.
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }

    /// Returns the offset as a platform-sized index.
    #[must_use]
    pub const fn as_usize(self) -> usize {
        self.0 as usize
    }

    /// Adds a byte count if the result can be represented.
    #[must_use]
    pub const fn checked_add(self, bytes: u32) -> Option<Self> {
        match self.0.checked_add(bytes) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }
}

impl fmt::Display for ImageOffset {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "0x{:08x}", self.0)
    }
}

impl Serialize for ImageOffset {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ImageOffset {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer
            .deserialize_any(HexU32Visitor::new("an image offset"))
            .map(Self)
    }
}

/// A virtual address in the MIPS address space.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct VirtualAddress(u32);

impl VirtualAddress {
    /// Creates a virtual address.
    #[must_use]
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// Returns the numeric address.
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }

    /// Adds a byte count with MIPS address-space wrapping.
    #[must_use]
    pub const fn wrapping_add(self, bytes: u32) -> Self {
        Self(self.0.wrapping_add(bytes))
    }

    /// Adds a signed byte displacement with MIPS address-space wrapping.
    #[must_use]
    pub const fn wrapping_add_signed(self, bytes: i32) -> Self {
        Self(self.0.wrapping_add(bytes.cast_unsigned()))
    }

    /// Reports whether the address is aligned to a four-byte instruction.
    #[must_use]
    pub const fn is_word_aligned(self) -> bool {
        self.0.is_multiple_of(4)
    }
}

impl fmt::Display for VirtualAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "0x{:08x}", self.0)
    }
}

impl Serialize for VirtualAddress {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for VirtualAddress {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer
            .deserialize_any(HexU32Visitor::new("a virtual address"))
            .map(Self)
    }
}

/// A physical address derived from a MIPS segment address.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PhysicalAddress(u32);

impl PhysicalAddress {
    /// Creates a physical address.
    #[must_use]
    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    /// Returns the numeric address.
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }
}

impl fmt::Display for PhysicalAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "0x{:08x}", self.0)
    }
}

impl Serialize for PhysicalAddress {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for PhysicalAddress {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer
            .deserialize_any(HexU32Visitor::new("a physical address"))
            .map(Self)
    }
}

/// A stable identifier for one address-space mapping.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RegionId(String);

impl RegionId {
    /// Creates a region identifier.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Returns the identifier text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RegionId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// A storage location interpreted through a specific mapped region.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct ProgramLocation {
    /// The mapping through which the location was resolved.
    pub region: RegionId,
    /// The canonical storage offset.
    pub image_offset: ImageOffset,
}

/// A view of canonical storage at a MIPS virtual address.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MappedRegion {
    /// Stable region identifier.
    pub id: RegionId,
    /// Human-readable region name.
    pub name: String,
    /// First byte in canonical storage.
    pub storage_start: ImageOffset,
    /// Number of mapped bytes.
    pub length: u32,
    /// First address at which the bytes are visible.
    pub execution_start: VirtualAddress,
}

impl MappedRegion {
    /// Resolves an address through this mapping.
    #[must_use]
    pub fn resolve(&self, address: VirtualAddress) -> Option<ProgramLocation> {
        let displacement = address.value().wrapping_sub(self.execution_start.value());
        if displacement >= self.length {
            return None;
        }
        Some(ProgramLocation {
            region: self.id.clone(),
            image_offset: self.storage_start.checked_add(displacement)?,
        })
    }

    /// Converts a canonical storage offset through this mapping.
    #[must_use]
    pub fn address_for(&self, offset: ImageOffset) -> Option<VirtualAddress> {
        let displacement = offset.value().checked_sub(self.storage_start.value())?;
        if displacement >= self.length {
            return None;
        }
        Some(self.execution_start.wrapping_add(displacement))
    }
}

struct HexU32Visitor {
    expectation: &'static str,
}

impl HexU32Visitor {
    const fn new(expectation: &'static str) -> Self {
        Self { expectation }
    }
}

impl Visitor<'_> for HexU32Visitor {
    type Value = u32;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.expectation)
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        u32::try_from(value).map_err(|_| E::custom("address does not fit in 32 bits"))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        u32::try_from(value).map_err(|_| E::custom("address must be non-negative"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        let (digits, radix) = value
            .strip_prefix("0x")
            .map_or((value, 10), |digits| (digits, 16));
        u32::from_str_radix(digits, radix).map_err(E::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::{ImageOffset, MappedRegion, RegionId, VirtualAddress};

    #[test]
    fn mapped_region_round_trips_offsets() {
        let region = MappedRegion {
            id: RegionId::new("test"),
            name: "Test".to_owned(),
            storage_start: ImageOffset::new(0x100),
            length: 0x40,
            execution_start: VirtualAddress::new(0x8000_0000),
        };
        let address = region.address_for(ImageOffset::new(0x120)).unwrap();
        assert_eq!(address, VirtualAddress::new(0x8000_0020));
        assert_eq!(
            region.resolve(address).unwrap().image_offset,
            ImageOffset::new(0x120)
        );
    }

    #[test]
    fn addresses_serialize_as_hexadecimal_strings() {
        let encoded = serde_json::to_string(&VirtualAddress::new(0xbfc0_0200)).unwrap();
        assert_eq!(encoded, "\"0xbfc00200\"");
        let decoded: VirtualAddress = serde_json::from_str("\"0xbfc00200\"").unwrap();
        assert_eq!(decoded, VirtualAddress::new(0xbfc0_0200));
    }
}
