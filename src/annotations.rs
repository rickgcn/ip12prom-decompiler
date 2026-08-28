//! Strict, image-bound external annotations for repeatable analysis.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::address::VirtualAddress;
use crate::image::{IP12_EXECUTION_BASE, IP12_PROM_SIZE, PromImage};

/// Supported annotation document schema.
pub const ANNOTATION_SCHEMA_VERSION: u32 = 1;

/// Errors raised while reading or validating strict annotations.
#[derive(Debug, Error)]
pub enum AnnotationError {
    /// The annotation file could not be read.
    #[error("failed to read annotation file {path}: {source}")]
    Read {
        /// Requested path.
        path: String,
        /// Underlying file-system error.
        source: std::io::Error,
    },
    /// JSON decoding failed.
    #[error("failed to parse annotation file {path}: {source}")]
    Parse {
        /// Requested path.
        path: String,
        /// JSON error.
        source: serde_json::Error,
    },
    /// The document uses an unsupported schema.
    #[error("annotation schema {actual} is unsupported; expected {expected}")]
    UnsupportedSchema {
        /// Supported version.
        expected: u32,
        /// Document version.
        actual: u32,
    },
    /// The document is bound to another PROM image.
    #[error("annotation image hash {actual} does not match input {expected}")]
    ImageHashMismatch {
        /// Input image hash.
        expected: String,
        /// Annotation document hash.
        actual: String,
    },
    /// An image hash is not a complete SHA-256 value.
    #[error("annotation image hash must contain exactly 64 hexadecimal digits")]
    InvalidImageHash,
    /// An annotation address cannot be represented by the IP12 execution map.
    #[error("{kind} annotation {index} address {address} is outside the IP12 PROM")]
    AddressOutsideProm {
        /// Annotation collection.
        kind: &'static str,
        /// Zero-based entry index.
        index: usize,
        /// Invalid address.
        address: VirtualAddress,
    },
    /// An instruction-oriented annotation is not word aligned.
    #[error("{kind} annotation {index} address {address} is not word aligned")]
    UnalignedAddress {
        /// Annotation collection.
        kind: &'static str,
        /// Zero-based entry index.
        index: usize,
        /// Invalid address.
        address: VirtualAddress,
    },
    /// An annotated half-open range is empty, reversed, or outside the PROM.
    #[error("{kind} annotation {index} has invalid range {start}..{end}")]
    InvalidRange {
        /// Annotation collection.
        kind: &'static str,
        /// Zero-based entry index.
        index: usize,
        /// Inclusive start.
        start: VirtualAddress,
        /// Exclusive end.
        end: VirtualAddress,
    },
    /// Data annotations overlap and therefore classify bytes ambiguously.
    #[error("data annotations {first} and {second} overlap")]
    OverlappingDataRanges {
        /// First zero-based entry index.
        first: usize,
        /// Second zero-based entry index.
        second: usize,
    },
    /// A symbol cannot be emitted as a GNU assembler label.
    #[error("{kind} annotation {index} has invalid symbol name {name:?}")]
    InvalidSymbol {
        /// Annotation collection.
        kind: &'static str,
        /// Zero-based entry index.
        index: usize,
        /// Invalid symbol.
        name: String,
    },
    /// Two symbols use the same emitted name.
    #[error("symbol name {name:?} is duplicated")]
    DuplicateSymbol {
        /// Duplicated symbol.
        name: String,
    },
    /// A strict symbol uses a name reserved by generated source.
    #[error("symbol name {name:?} is reserved by generated source")]
    ReservedSymbol {
        /// Reserved symbol.
        name: String,
    },
    /// Two entries of the same collection use one address.
    #[error("{kind} annotations {first} and {second} both use address {address}")]
    DuplicateAddress {
        /// Annotation collection.
        kind: &'static str,
        /// First zero-based entry index.
        first: usize,
        /// Second zero-based entry index.
        second: usize,
        /// Duplicated address.
        address: VirtualAddress,
    },
    /// Descriptive text is present but empty or whitespace-only.
    #[error("{kind} annotation {index} field {field} must not be empty")]
    EmptyText {
        /// Annotation collection.
        kind: &'static str,
        /// Zero-based entry index.
        index: usize,
        /// Empty field name.
        field: &'static str,
    },
    /// At least one validated annotation was never consumed.
    #[error("validated annotations were not consumed: {keys:?}")]
    UnusedAnnotations {
        /// Stable keys for unused entries.
        keys: Vec<String>,
    },
}

/// Top-level strict annotation document.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnnotationFile {
    /// Schema version, currently `1`.
    pub schema_version: u32,
    /// SHA-256 hash of device-layout input bytes.
    pub image_sha256: String,
    /// Manually identified function entries.
    #[serde(default)]
    pub functions: Vec<FunctionAnnotation>,
    /// Emitted labels.
    #[serde(default)]
    pub labels: Vec<LabelAnnotation>,
    /// Address-associated comments.
    #[serde(default)]
    pub comments: Vec<CommentAnnotation>,
    /// Explicit content classifications.
    #[serde(default)]
    pub data_ranges: Vec<DataRangeAnnotation>,
    /// Descriptive named address ranges.
    #[serde(default)]
    pub regions: Vec<RegionAnnotation>,
}

impl AnnotationFile {
    /// Loads and validates a strict document for `image`.
    ///
    /// # Errors
    ///
    /// Returns [`AnnotationError`] when the file cannot be read or parsed, or
    /// when any schema, hash, address, range, or symbol invariant is violated.
    pub fn load(path: &Path, image: &PromImage) -> Result<Self, AnnotationError> {
        let text = fs::read_to_string(path).map_err(|source| AnnotationError::Read {
            path: path.display().to_string(),
            source,
        })?;
        let document = serde_json::from_str(&text).map_err(|source| AnnotationError::Parse {
            path: path.display().to_string(),
            source,
        })?;
        Self::validate(document, image)
    }

    /// Validates an already decoded document for `image`.
    ///
    /// # Errors
    ///
    /// Returns [`AnnotationError`] when any schema, hash, address, range, or
    /// symbol invariant is violated.
    pub fn validate(document: Self, image: &PromImage) -> Result<Self, AnnotationError> {
        if document.schema_version != ANNOTATION_SCHEMA_VERSION {
            return Err(AnnotationError::UnsupportedSchema {
                expected: ANNOTATION_SCHEMA_VERSION,
                actual: document.schema_version,
            });
        }
        if document.image_sha256.len() != 64
            || !document
                .image_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(AnnotationError::InvalidImageHash);
        }
        if !document
            .image_sha256
            .eq_ignore_ascii_case(image.raw_sha256())
        {
            return Err(AnnotationError::ImageHashMismatch {
                expected: image.raw_sha256().to_owned(),
                actual: document.image_sha256.clone(),
            });
        }
        validate_point_annotations(&document, image)?;
        validate_ranges(&document)?;
        validate_symbols(&document)?;
        validate_text(&document)?;
        Ok(document)
    }

    /// Creates an empty, valid document bound to `image`.
    #[must_use]
    pub fn empty(image: &PromImage) -> Self {
        Self {
            schema_version: ANNOTATION_SCHEMA_VERSION,
            image_sha256: image.raw_sha256().to_owned(),
            functions: Vec::new(),
            labels: Vec::new(),
            comments: Vec::new(),
            data_ranges: Vec::new(),
            regions: Vec::new(),
        }
    }
}

/// Manually identified function entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionAnnotation {
    /// Function entry address.
    pub address: VirtualAddress,
    /// Optional emitted function symbol.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional descriptive text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Emitted symbol at an address.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelAnnotation {
    /// Label address.
    pub address: VirtualAddress,
    /// GNU assembler symbol.
    pub name: String,
}

/// Human-authored comment attached to an address.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommentAnnotation {
    /// Comment address.
    pub address: VirtualAddress,
    /// Comment text.
    pub text: String,
}

/// Explicit data classification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataRangeAnnotation {
    /// Inclusive start address.
    pub start: VirtualAddress,
    /// Exclusive end address.
    pub end: VirtualAddress,
    /// Requested data classification.
    pub kind: AnnotatedDataKind,
    /// Optional descriptive name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Classification available for explicit data ranges.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnnotatedDataKind {
    /// General opaque data.
    Data,
    /// NUL-terminated or fixed-width text bytes.
    String,
    /// Alignment or unused fill bytes.
    Padding,
}

/// Descriptive named address range used in maps and reports.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegionAnnotation {
    /// Inclusive start address.
    pub start: VirtualAddress,
    /// Exclusive end address.
    pub end: VirtualAddress,
    /// Human-readable region name.
    pub name: String,
}

/// Tracks that every validated annotation contributes to an output.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AnnotationUsage {
    expected: BTreeSet<String>,
    consumed: BTreeSet<String>,
}

impl AnnotationUsage {
    /// Creates a tracker containing all entries in `annotations`.
    #[must_use]
    pub fn new(annotations: &AnnotationFile) -> Self {
        let mut expected = BTreeSet::new();
        add_expected(&mut expected, "function", annotations.functions.len());
        add_expected(&mut expected, "label", annotations.labels.len());
        add_expected(&mut expected, "comment", annotations.comments.len());
        add_expected(&mut expected, "data_range", annotations.data_ranges.len());
        add_expected(&mut expected, "region", annotations.regions.len());
        Self {
            expected,
            consumed: BTreeSet::new(),
        }
    }

    /// Marks one zero-based annotation entry as consumed.
    pub fn consume(&mut self, kind: &'static str, index: usize) {
        self.consumed.insert(annotation_key(kind, index));
    }

    /// Verifies that every known annotation was consumed exactly by identity.
    ///
    /// # Errors
    ///
    /// Returns [`AnnotationError::UnusedAnnotations`] with stable keys when at
    /// least one annotation did not contribute to the analysis or output.
    pub fn verify_all_used(&self) -> Result<(), AnnotationError> {
        let keys: Vec<String> = self.expected.difference(&self.consumed).cloned().collect();
        if keys.is_empty() {
            Ok(())
        } else {
            Err(AnnotationError::UnusedAnnotations { keys })
        }
    }
}

fn validate_point_annotations(
    document: &AnnotationFile,
    image: &PromImage,
) -> Result<(), AnnotationError> {
    for (index, function) in document.functions.iter().enumerate() {
        validate_point("function", index, function.address, image)?;
    }
    for (index, label) in document.labels.iter().enumerate() {
        validate_point("label", index, label.address, image)?;
    }
    for (index, comment) in document.comments.iter().enumerate() {
        validate_point("comment", index, comment.address, image)?;
    }
    reject_duplicate_addresses(
        "function",
        document.functions.iter().map(|entry| entry.address),
    )?;
    reject_duplicate_addresses("label", document.labels.iter().map(|entry| entry.address))?;
    Ok(())
}

fn validate_point(
    kind: &'static str,
    index: usize,
    address: VirtualAddress,
    image: &PromImage,
) -> Result<(), AnnotationError> {
    if !address.is_word_aligned() {
        return Err(AnnotationError::UnalignedAddress {
            kind,
            index,
            address,
        });
    }
    if image
        .resolve_in(crate::image::IP12_EXECUTION_REGION, address)
        .is_none()
    {
        return Err(AnnotationError::AddressOutsideProm {
            kind,
            index,
            address,
        });
    }
    Ok(())
}

fn reject_duplicate_addresses(
    kind: &'static str,
    addresses: impl Iterator<Item = VirtualAddress>,
) -> Result<(), AnnotationError> {
    let mut seen = BTreeMap::new();
    for (index, address) in addresses.enumerate() {
        if let Some(first) = seen.insert(address, index) {
            return Err(AnnotationError::DuplicateAddress {
                kind,
                first,
                second: index,
                address,
            });
        }
    }
    Ok(())
}

fn validate_ranges(document: &AnnotationFile) -> Result<(), AnnotationError> {
    let mut data_ranges = Vec::with_capacity(document.data_ranges.len());
    for (index, range) in document.data_ranges.iter().enumerate() {
        validate_range("data_range", index, range.start, range.end)?;
        data_ranges.push((range.start, range.end, index));
    }
    data_ranges.sort_unstable();
    for pair in data_ranges.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(AnnotationError::OverlappingDataRanges {
                first: pair[0].2,
                second: pair[1].2,
            });
        }
    }
    for (index, region) in document.regions.iter().enumerate() {
        validate_range("region", index, region.start, region.end)?;
    }
    Ok(())
}

fn validate_range(
    kind: &'static str,
    index: usize,
    start: VirtualAddress,
    end: VirtualAddress,
) -> Result<(), AnnotationError> {
    let prom_start = IP12_EXECUTION_BASE.value();
    let prom_end = prom_start + u32::try_from(IP12_PROM_SIZE).expect("PROM size fits in u32");
    if start.value() < prom_start || end.value() > prom_end || start.value() >= end.value() {
        return Err(AnnotationError::InvalidRange {
            kind,
            index,
            start,
            end,
        });
    }
    Ok(())
}

fn validate_symbols(document: &AnnotationFile) -> Result<(), AnnotationError> {
    let mut names = BTreeSet::new();
    for (index, function) in document.functions.iter().enumerate() {
        if let Some(name) = &function.name {
            validate_symbol("function", index, name, &mut names)?;
        }
    }
    for (index, label) in document.labels.iter().enumerate() {
        validate_symbol("label", index, &label.name, &mut names)?;
    }
    Ok(())
}

fn validate_text(document: &AnnotationFile) -> Result<(), AnnotationError> {
    for (index, function) in document.functions.iter().enumerate() {
        if function
            .description
            .as_ref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return Err(AnnotationError::EmptyText {
                kind: "function",
                index,
                field: "description",
            });
        }
    }
    for (index, comment) in document.comments.iter().enumerate() {
        if comment.text.trim().is_empty() {
            return Err(AnnotationError::EmptyText {
                kind: "comment",
                index,
                field: "text",
            });
        }
    }
    for (index, range) in document.data_ranges.iter().enumerate() {
        if range
            .name
            .as_ref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return Err(AnnotationError::EmptyText {
                kind: "data_range",
                index,
                field: "name",
            });
        }
    }
    for (index, region) in document.regions.iter().enumerate() {
        if region.name.trim().is_empty() {
            return Err(AnnotationError::EmptyText {
                kind: "region",
                index,
                field: "name",
            });
        }
    }
    Ok(())
}

fn validate_symbol(
    kind: &'static str,
    index: usize,
    name: &str,
    names: &mut BTreeSet<String>,
) -> Result<(), AnnotationError> {
    if name == "_start" {
        return Err(AnnotationError::ReservedSymbol {
            name: name.to_owned(),
        });
    }
    let mut bytes = name.bytes();
    let valid_first = bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'.' | b'$'));
    let valid_rest =
        bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'$'));
    if !valid_first || !valid_rest {
        return Err(AnnotationError::InvalidSymbol {
            kind,
            index,
            name: name.to_owned(),
        });
    }
    if !names.insert(name.to_owned()) {
        return Err(AnnotationError::DuplicateSymbol {
            name: name.to_owned(),
        });
    }
    Ok(())
}

fn add_expected(expected: &mut BTreeSet<String>, kind: &'static str, count: usize) {
    expected.extend((0..count).map(|index| annotation_key(kind, index)));
}

fn annotation_key(kind: &'static str, index: usize) -> String {
    format!("{kind}:{index}")
}

#[cfg(test)]
mod tests {
    use super::{
        ANNOTATION_SCHEMA_VERSION, AnnotationError, AnnotationFile, AnnotationUsage,
        FunctionAnnotation, LabelAnnotation,
    };
    use crate::address::VirtualAddress;
    use crate::image::{IP12_PROM_SIZE, PromImage};

    fn image() -> PromImage {
        PromImage::from_bytes(vec![0; IP12_PROM_SIZE]).unwrap()
    }

    #[test]
    fn rejects_document_for_another_image() {
        let mut document = AnnotationFile::empty(&image());
        document.image_sha256 = "00".repeat(32);
        assert!(matches!(
            AnnotationFile::validate(document, &image()).unwrap_err(),
            AnnotationError::ImageHashMismatch { .. }
        ));
    }

    #[test]
    fn rejects_unaligned_function_entry() {
        let input = image();
        let mut document = AnnotationFile::empty(&input);
        document.functions.push(FunctionAnnotation {
            address: VirtualAddress::new(0xbfc0_0201),
            name: None,
            description: None,
        });
        assert!(matches!(
            AnnotationFile::validate(document, &input).unwrap_err(),
            AnnotationError::UnalignedAddress { .. }
        ));
    }

    #[test]
    fn usage_tracker_reports_unconsumed_entries() {
        let input = image();
        let document = AnnotationFile {
            schema_version: ANNOTATION_SCHEMA_VERSION,
            image_sha256: input.raw_sha256().to_owned(),
            functions: vec![FunctionAnnotation {
                address: VirtualAddress::new(0xbfc0_0200),
                name: Some("reset".to_owned()),
                description: None,
            }],
            labels: Vec::new(),
            comments: Vec::new(),
            data_ranges: Vec::new(),
            regions: Vec::new(),
        };
        let usage = AnnotationUsage::new(&document);
        assert!(matches!(
            usage.verify_all_used().unwrap_err(),
            AnnotationError::UnusedAnnotations { .. }
        ));
    }

    #[test]
    fn annotation_schema_is_valid_json() {
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../schema/annotations.schema.json")).unwrap();
        assert_eq!(schema["title"], "IP12 PROM annotations");
    }

    #[test]
    fn rejects_reserved_generated_symbol() {
        let input = image();
        let mut document = AnnotationFile::empty(&input);
        document.labels.push(LabelAnnotation {
            address: VirtualAddress::new(0xbfc0_0200),
            name: "_start".to_owned(),
        });
        assert!(matches!(
            AnnotationFile::validate(document, &input).unwrap_err(),
            AnnotationError::ReservedSymbol { .. }
        ));
    }
}
