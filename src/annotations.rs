//! Strict, image-bound external annotations for repeatable analysis.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::address::VirtualAddress;
use crate::image::{IP12_EXECUTION_BASE, IP12_PROM_SIZE, PromImage};

/// Supported annotation document schema.
pub const ANNOTATION_SCHEMA_VERSION: u32 = 3;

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
    /// Descriptive regions overlap and therefore define conflicting policy.
    #[error("region annotations {first} and {second} overlap")]
    OverlappingRegions {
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
    /// A code seed's cited pointer word does not contain its target address.
    #[error("code-seed annotation {index} pointer at {pointer} contains {actual}, not {expected}")]
    CodeSeedPointerMismatch {
        /// Zero-based code-seed index.
        index: usize,
        /// Address of the cited pointer word.
        pointer: VirtualAddress,
        /// Target required by the annotation.
        expected: VirtualAddress,
        /// Raw value read from the cited pointer word.
        actual: VirtualAddress,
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
    /// Schema version, currently `3`.
    pub schema_version: u32,
    /// SHA-256 hash of device-layout input bytes.
    pub image_sha256: String,
    /// Manually identified function entries.
    #[serde(default)]
    pub functions: Vec<FunctionAnnotation>,
    /// Non-function code roots backed by exact PROM pointer words.
    #[serde(default)]
    pub code_seeds: Vec<CodeSeedAnnotation>,
    /// PROM code copied to another address space and executed there.
    #[serde(default)]
    pub relocated_code: Vec<RelocatedCodeAnnotation>,
    /// PROM continuations carried across asynchronous register-preserving paths.
    #[serde(default)]
    pub register_continuations: Vec<RegisterContinuationAnnotation>,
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
            code_seeds: Vec::new(),
            relocated_code: Vec::new(),
            register_continuations: Vec::new(),
            labels: Vec::new(),
            comments: Vec::new(),
            data_ranges: Vec::new(),
            regions: Vec::new(),
        }
    }
}

/// A non-function code root backed by an exact PROM pointer word.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeSeedAnnotation {
    /// Code address reached by tracing from this seed.
    pub address: VirtualAddress,
    /// PROM word whose value normalizes exactly to `address`.
    pub pointer: VirtualAddress,
}

/// A PROM instruction range copied to runtime memory and executed there.
///
/// The cited instructions are checked against decoded memory operations,
/// propagated constants, transfer targets, and delay-slot state before the
/// annotation is accepted by the analysis pipeline.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelocatedCodeAnnotation {
    /// Inclusive start of the instruction bytes in the PROM.
    pub source_start: VirtualAddress,
    /// Exclusive end of the instruction bytes in the PROM.
    pub source_end: VirtualAddress,
    /// First runtime destination byte receiving `source_start`.
    pub destination_start: VirtualAddress,
    /// Evidence establishing how the complete byte range is copied.
    pub copy: RelocationCopyAnnotation,
    /// Evidence establishing how the relocated bytes execute.
    pub execution: RelocationExecutionAnnotation,
}

/// Evidence modes for copying a PROM code range to runtime memory.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RelocationCopyAnnotation {
    /// A loop copies words until a propagated source-end bound.
    Loop {
        /// Reachable load establishing the first copied PROM word.
        load: VirtualAddress,
        /// Reachable store establishing the first runtime destination word.
        store: VirtualAddress,
        /// Reachable comparison carrying `source_end` as the copy bound.
        bound: VirtualAddress,
    },
    /// Individual load/store pairs establish every copied word.
    ExplicitWords {
        /// Source-ordered word-copy evidence.
        pairs: Vec<RelocationWordCopyAnnotation>,
    },
}

/// One explicit word copy used to install runtime code.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelocationWordCopyAnnotation {
    /// Reachable word load from the next source address.
    pub load: VirtualAddress,
    /// Reachable word store to the matching destination address.
    pub store: VirtualAddress,
}

/// Evidence modes for executing relocated code.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RelocationExecutionAnnotation {
    /// Reachable code immediately jumps to the relocated destination.
    IndirectTransfer {
        /// Reachable indirect transfer entering `destination_start`.
        transfer: VirtualAddress,
        /// PROM address supplied to the relocated code as its continuation.
        continuation: VirtualAddress,
    },
    /// The destination is an architectural CPU exception-vector address.
    ExceptionVector,
}

/// A PROM continuation preserved in a register across an asynchronous path.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterContinuationAnnotation {
    /// Code address reached by the indirect transfer.
    pub address: VirtualAddress,
    /// Exact dataflow state that carries `address`.
    pub observation: RegisterContinuationObservationAnnotation,
    /// Optional register-to-register copy feeding the transfer register.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff: Option<VirtualAddress>,
    /// Register-indirect jump consuming the preserved continuation.
    pub transfer: VirtualAddress,
}

/// Dataflow state cited by a register-preserved continuation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RegisterContinuationObservationAnnotation {
    /// State on entry to a reachable instruction.
    InstructionEntry {
        /// Instruction whose input state is observed.
        instruction: VirtualAddress,
    },
    /// State after a reachable control transfer's delay slot executes.
    PostDelay {
        /// Control-transfer instruction owning the delay slot.
        transfer: VirtualAddress,
    },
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
    /// Whether control flow may execute bytes in the region.
    pub kind: RegionKind,
    /// Human-readable region name.
    pub name: String,
}

/// Execution policy associated with a descriptive PROM region.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegionKind {
    /// Region may contain executable instructions.
    Executable,
    /// Region is proven not to contain executable instructions.
    NonExecutable,
}

impl AnnotationFile {
    /// Returns the strict non-executable region containing `address`.
    #[must_use]
    pub fn non_executable_region(&self, address: VirtualAddress) -> Option<usize> {
        self.regions.iter().position(|region| {
            region.kind == RegionKind::NonExecutable
                && address >= region.start
                && address < region.end
        })
    }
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
        add_expected(&mut expected, "code_seed", annotations.code_seeds.len());
        add_expected(
            &mut expected,
            "relocated_code",
            annotations.relocated_code.len(),
        );
        add_expected(
            &mut expected,
            "register_continuation",
            annotations.register_continuations.len(),
        );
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
    for (index, seed) in document.code_seeds.iter().enumerate() {
        validate_point("code_seed", index, seed.address, image)?;
        validate_point("code_seed_pointer", index, seed.pointer, image)?;
        let location = image
            .resolve_in(crate::image::IP12_EXECUTION_REGION, seed.pointer)
            .expect("validated code-seed pointer is mapped");
        let value = image
            .canonical()
            .read_word(location.image_offset)
            .expect("validated aligned code-seed pointer has four bytes");
        if image.execution_address(VirtualAddress::new(value)) != Some(seed.address) {
            return Err(AnnotationError::CodeSeedPointerMismatch {
                index,
                pointer: seed.pointer,
                expected: seed.address,
                actual: VirtualAddress::new(value),
            });
        }
    }
    validate_relocated_points(document, image)?;
    validate_register_continuation_points(document, image)?;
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
    reject_duplicate_addresses(
        "code_seed",
        document.code_seeds.iter().map(|entry| entry.address),
    )?;
    reject_duplicate_addresses(
        "relocated_code_source_start",
        document
            .relocated_code
            .iter()
            .map(|entry| entry.source_start),
    )?;
    reject_duplicate_addresses(
        "relocated_code_transfer",
        document
            .relocated_code
            .iter()
            .filter_map(|entry| match &entry.execution {
                RelocationExecutionAnnotation::IndirectTransfer { transfer, .. } => Some(*transfer),
                RelocationExecutionAnnotation::ExceptionVector => None,
            }),
    )?;
    reject_duplicate_addresses(
        "register_continuation",
        document
            .register_continuations
            .iter()
            .map(|entry| entry.address),
    )?;
    reject_duplicate_addresses("label", document.labels.iter().map(|entry| entry.address))?;
    Ok(())
}

fn validate_relocated_points(
    document: &AnnotationFile,
    image: &PromImage,
) -> Result<(), AnnotationError> {
    for (index, relocated) in document.relocated_code.iter().enumerate() {
        validate_point(
            "relocated_code_source_start",
            index,
            relocated.source_start,
            image,
        )?;
        if !relocated.source_end.is_word_aligned() {
            return Err(AnnotationError::UnalignedAddress {
                kind: "relocated_code_source_end",
                index,
                address: relocated.source_end,
            });
        }
        if !relocated.destination_start.is_word_aligned() {
            return Err(AnnotationError::UnalignedAddress {
                kind: "relocated_code_destination_start",
                index,
                address: relocated.destination_start,
            });
        }
        match &relocated.copy {
            RelocationCopyAnnotation::Loop { load, store, bound } => {
                validate_point("relocated_code_copy_load", index, *load, image)?;
                validate_point("relocated_code_copy_store", index, *store, image)?;
                validate_point("relocated_code_copy_bound", index, *bound, image)?;
            }
            RelocationCopyAnnotation::ExplicitWords { pairs } => {
                for pair in pairs {
                    validate_point("relocated_code_copy_load", index, pair.load, image)?;
                    validate_point("relocated_code_copy_store", index, pair.store, image)?;
                }
            }
        }
        if let RelocationExecutionAnnotation::IndirectTransfer {
            transfer,
            continuation,
        } = &relocated.execution
        {
            validate_point("relocated_code_transfer", index, *transfer, image)?;
            validate_point("relocated_code_continuation", index, *continuation, image)?;
        }
    }
    Ok(())
}

fn validate_register_continuation_points(
    document: &AnnotationFile,
    image: &PromImage,
) -> Result<(), AnnotationError> {
    for (index, continuation) in document.register_continuations.iter().enumerate() {
        validate_point("register_continuation", index, continuation.address, image)?;
        let observation = match &continuation.observation {
            RegisterContinuationObservationAnnotation::InstructionEntry { instruction } => {
                *instruction
            }
            RegisterContinuationObservationAnnotation::PostDelay { transfer } => *transfer,
        };
        validate_point(
            "register_continuation_observation",
            index,
            observation,
            image,
        )?;
        if let Some(handoff) = continuation.handoff {
            validate_point("register_continuation_handoff", index, handoff, image)?;
        }
        validate_point(
            "register_continuation_transfer",
            index,
            continuation.transfer,
            image,
        )?;
    }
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
    let mut regions = Vec::with_capacity(document.regions.len());
    for (index, region) in document.regions.iter().enumerate() {
        validate_range("region", index, region.start, region.end)?;
        regions.push((region.start, region.end, index));
    }
    regions.sort_unstable();
    for pair in regions.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(AnnotationError::OverlappingRegions {
                first: pair[0].2,
                second: pair[1].2,
            });
        }
    }
    for (index, relocated) in document.relocated_code.iter().enumerate() {
        validate_range(
            "relocated_code",
            index,
            relocated.source_start,
            relocated.source_end,
        )?;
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
        CodeSeedAnnotation, FunctionAnnotation, LabelAnnotation,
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
            code_seeds: Vec::new(),
            relocated_code: Vec::new(),
            register_continuations: Vec::new(),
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

    #[test]
    fn rejects_code_seed_without_matching_pointer_word() {
        let input = image();
        let mut document = AnnotationFile::empty(&input);
        document.code_seeds.push(CodeSeedAnnotation {
            address: VirtualAddress::new(0xbfc0_0200),
            pointer: VirtualAddress::new(0xbfc0_0300),
        });
        assert!(matches!(
            AnnotationFile::validate(document, &input).unwrap_err(),
            AnnotationError::CodeSeedPointerMismatch { .. }
        ));
    }
}
