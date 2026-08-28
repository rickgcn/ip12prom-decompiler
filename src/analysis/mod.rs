//! Whole-image IP12 PROM analysis pipeline and deterministic report model.

mod cfg;
mod classify;
mod dataflow;
mod discovery;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::address::{PhysicalAddress, VirtualAddress};
use crate::annotations::{AnnotationError, AnnotationFile, AnnotationUsage};
use crate::diagnostic::{Diagnostic, Severity};
use crate::image::{ImageError, ImageSummary, PromImage};
use crate::mips::{DecodedInstruction, MemoryAccessKind, MemoryWidth, Register};
use crate::vector::{VectorError, VectorTable};

/// Schema version of the deterministic analysis report.
pub const ANALYSIS_SCHEMA_VERSION: u32 = 1;

/// Errors that prevent a complete, trustworthy analysis report.
#[derive(Debug, Error)]
pub enum AnalysisError {
    /// Firmware vector validation failed.
    #[error(transparent)]
    Vector(#[from] VectorError),
    /// Canonical image access failed.
    #[error(transparent)]
    Image(#[from] ImageError),
    /// Strict annotation validation or consumption failed.
    #[error(transparent)]
    Annotation(#[from] AnnotationError),
    /// Abstract interpretation did not reach a fixed point.
    #[error("constant propagation did not converge after {iterations} state transitions")]
    DataflowDidNotConverge {
        /// Number of processed states.
        iterations: usize,
    },
    /// Analysis found a hard conflict, usually between code and strict data.
    #[error("analysis failed with {count} error diagnostics")]
    ErrorDiagnostics {
        /// Number of error-severity diagnostics.
        count: usize,
    },
}

/// Why an address is treated as a function entry.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EntryPointSource {
    /// Reset vector zero targets the address.
    ResetVector,
    /// Another fixed firmware vector targets the address.
    FirmwareVector {
        /// Zero-based vector slot.
        index: usize,
    },
    /// A direct call instruction targets the address.
    DirectCall {
        /// Calling instruction.
        from: VirtualAddress,
    },
    /// A constant-resolved indirect call targets the address.
    IndirectCall {
        /// Calling instruction.
        from: VirtualAddress,
    },
    /// A branch-and-link instruction targets the address.
    BranchAndLink {
        /// Calling instruction.
        from: VirtualAddress,
    },
    /// A strict external annotation identifies the address.
    Annotation {
        /// Zero-based function annotation.
        index: usize,
    },
}

/// One function entry and every independent source supporting it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EntryPoint {
    /// Function entry address.
    pub address: VirtualAddress,
    /// Optional strict annotation symbol.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Sources in deterministic order.
    pub sources: Vec<EntryPointSource>,
}

/// Kind of control-flow graph edge.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    /// Sequential execution into the next block.
    FallThrough,
    /// Taken conditional branch.
    BranchTaken,
    /// Unconditional direct or resolved indirect jump.
    Jump,
    /// Call edge to a separate function entry.
    Call,
    /// Return continuation after a call delay slot.
    CallReturn,
}

/// One directed edge between basic-block addresses.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct ControlFlowEdge {
    /// Edge behavior.
    pub kind: EdgeKind,
    /// Destination block address.
    pub target: VirtualAddress,
}

/// A maximal straight-line sequence, including any terminating delay slot.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BasicBlock {
    /// First instruction address.
    pub start: VirtualAddress,
    /// Address immediately after the final represented instruction.
    pub end: VirtualAddress,
    /// Instructions in execution order.
    pub instructions: Vec<VirtualAddress>,
    /// Outgoing graph edges.
    pub successors: Vec<ControlFlowEdge>,
    /// Function entries whose reachable subgraphs include this block.
    pub functions: Vec<VirtualAddress>,
}

/// Function membership recovered from call roots and the control-flow graph.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Function {
    /// Entry address.
    pub entry: VirtualAddress,
    /// Optional strict annotation symbol.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional strict annotation description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Member block starts in ascending order.
    pub blocks: Vec<VirtualAddress>,
}

/// One register constant known on entry to an instruction.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KnownRegisterValue {
    /// Register containing the value.
    pub register: Register,
    /// Exact 32-bit value.
    pub value: u32,
}

/// Constant-propagation facts on entry to one instruction.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstructionFacts {
    /// Instruction address.
    pub address: VirtualAddress,
    /// Known non-zero-register constants.
    pub constants: Vec<KnownRegisterValue>,
}

/// A resolved target of a register-indirect transfer.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IndirectTarget {
    /// Indirect jump or call instruction.
    pub instruction: VirtualAddress,
    /// Possible constant targets in ascending order.
    pub targets: Vec<VirtualAddress>,
}

/// One constant-derived memory reference.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MemoryReference {
    /// Referencing instruction.
    pub instruction: VirtualAddress,
    /// Access direction.
    pub kind: MemoryAccessKind,
    /// Access width or merge behavior.
    pub width: MemoryWidth,
    /// Computed MIPS virtual address.
    pub target_virtual: VirtualAddress,
    /// Normalized physical address, when the segment permits conversion.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_physical: Option<PhysicalAddress>,
    /// Whether the target belongs to an IP12 device range.
    pub is_mmio: bool,
    /// Exact hardware register name, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware_symbol: Option<String>,
}

/// One ASCII string established from a referenced or annotated range.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IdentifiedString {
    /// First character address.
    pub address: VirtualAddress,
    /// Byte count excluding a terminating NUL.
    pub length: usize,
    /// Decoded ASCII text.
    pub value: String,
    /// Instructions whose constant memory targets identify the string.
    pub references: Vec<VirtualAddress>,
}

/// Final byte classification.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentKind {
    /// No stronger evidence is available.
    Unknown,
    /// Reachable or fixed-vector instruction bytes.
    Instruction,
    /// Opaque data bytes.
    Data,
    /// Text bytes.
    String,
    /// Repeated alignment or unused fill bytes.
    Padding,
}

/// Independent evidence supporting a byte classification.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClassificationEvidence {
    /// Byte belongs to the validated fixed vector table.
    FirmwareVector,
    /// Instruction was reached from a control-flow seed.
    ReachableCode,
    /// Strict data annotation requested the classification.
    Annotation {
        /// Zero-based data-range annotation.
        index: usize,
    },
    /// Constant memory reference addresses the bytes.
    MemoryReference {
        /// Referencing instruction.
        from: VirtualAddress,
    },
    /// A propagated register constant points at the bytes.
    ConstantAddress {
        /// Instruction receiving the known input state.
        from: VirtualAddress,
    },
    /// A referenced printable NUL-terminated sequence was found.
    StringHeuristic,
    /// A sufficiently long uniform fill run was found.
    FillPattern {
        /// Repeated byte.
        byte: u8,
    },
}

/// Half-open run of bytes with the same classification and evidence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ContentRange {
    /// Inclusive virtual start.
    pub start: VirtualAddress,
    /// Exclusive virtual end.
    pub end: VirtualAddress,
    /// Final classification.
    pub kind: ContentKind,
    /// Supporting evidence in deterministic order.
    pub evidence: Vec<ClassificationEvidence>,
}

/// Counts useful for inspecting an analysis without parsing every record.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AnalysisSummary {
    /// Number of decoded code instructions, including delay slots.
    pub instruction_count: usize,
    /// Number of recovered basic blocks.
    pub basic_block_count: usize,
    /// Number of function entries.
    pub function_count: usize,
    /// Number of constant memory references.
    pub memory_reference_count: usize,
    /// Number of identified strings.
    pub string_count: usize,
    /// Number of unresolved indirect transfers.
    pub unresolved_indirect_count: usize,
}

/// Complete deterministic analysis result for one PROM image.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AnalysisReport {
    /// Report schema version.
    pub schema_version: u32,
    /// Input hashes, byte count, and address mappings.
    pub image: ImageSummary,
    /// Validated firmware vectors.
    pub vectors: VectorTable,
    /// Function-entry evidence.
    pub entry_points: Vec<EntryPoint>,
    /// Decoded instructions in ascending address order.
    pub instructions: Vec<DecodedInstruction>,
    /// Recovered basic blocks.
    pub basic_blocks: Vec<BasicBlock>,
    /// Function-to-block memberships.
    pub functions: Vec<Function>,
    /// Fixed-point register facts.
    pub instruction_facts: Vec<InstructionFacts>,
    /// Constant-resolved indirect transfers.
    pub indirect_targets: Vec<IndirectTarget>,
    /// Constant-derived memory references.
    pub memory_references: Vec<MemoryReference>,
    /// Referenced or annotated ASCII strings.
    pub strings: Vec<IdentifiedString>,
    /// Complete, non-overlapping PROM byte map.
    pub content: Vec<ContentRange>,
    /// Strict annotations applied to the report and emitted source.
    pub annotations: AnnotationFile,
    /// Stable diagnostics.
    pub diagnostics: Vec<Diagnostic>,
    /// Aggregate counts.
    pub summary: AnalysisSummary,
}

impl AnalysisReport {
    /// Reports whether any retained diagnostic has error severity.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity == Severity::Error)
    }
}

/// Runs vector validation, iterative code discovery, fixed-point dataflow,
/// control-flow recovery, and content classification.
///
/// # Errors
///
/// Returns [`AnalysisError`] when vectors or bytes are invalid, dataflow does
/// not converge, strict annotations are not consumed, or hard classification
/// conflicts remain.
pub fn analyze(
    image: &PromImage,
    annotations: &AnnotationFile,
) -> Result<AnalysisReport, AnalysisError> {
    let vectors = VectorTable::parse(image)?;
    let mut resolved_targets: BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>> = BTreeMap::new();
    let (discovered, flow) = loop {
        let discovered = discovery::discover(image, &vectors, annotations, &resolved_targets)?;
        let flow = dataflow::propagate(image, &discovered)?;
        let mut changed = false;
        for (instruction, targets) in &flow.indirect_targets {
            let known = resolved_targets.entry(*instruction).or_default();
            let previous = known.len();
            known.extend(targets);
            changed |= known.len() != previous;
        }
        if !changed {
            break (discovered, flow);
        }
    };

    let (mut basic_blocks, functions) = cfg::build(&discovered, annotations, &resolved_targets);
    cfg::assign_function_membership(&mut basic_blocks, &functions);
    let classified = classify::classify(image, &vectors, annotations, &discovered, &flow);

    let mut usage = AnnotationUsage::new(annotations);
    consume_annotations(annotations, &mut usage);
    usage.verify_all_used()?;

    let entry_points = discovery::public_entry_points(&discovered, annotations);
    let mut diagnostics = discovered.diagnostics.clone();
    diagnostics.extend(flow.diagnostics);
    diagnostics.extend(classified.diagnostics);
    diagnostics.sort_by(|left, right| {
        left.address
            .cmp(&right.address)
            .then_with(|| left.code.cmp(&right.code))
            .then_with(|| left.message.cmp(&right.message))
    });
    let error_count = diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Error)
        .count();
    if error_count != 0 {
        return Err(AnalysisError::ErrorDiagnostics { count: error_count });
    }

    let instructions: Vec<DecodedInstruction> = discovered.instructions.values().cloned().collect();
    let resolved_instructions: BTreeSet<VirtualAddress> =
        resolved_targets.keys().copied().collect();
    let indirect_targets = resolved_targets
        .into_iter()
        .map(|(instruction, targets)| IndirectTarget {
            instruction,
            targets: targets.into_iter().collect(),
        })
        .collect();
    let unresolved_indirect_count = instructions
        .iter()
        .filter(|instruction| {
            matches!(
                instruction.flow,
                crate::mips::Flow::IndirectJump { .. } | crate::mips::Flow::IndirectCall { .. }
            ) && !resolved_instructions.contains(&instruction.address)
        })
        .count();
    let summary = AnalysisSummary {
        instruction_count: instructions.len(),
        basic_block_count: basic_blocks.len(),
        function_count: functions.len(),
        memory_reference_count: classified.memory_references.len(),
        string_count: classified.strings.len(),
        unresolved_indirect_count,
    };
    Ok(AnalysisReport {
        schema_version: ANALYSIS_SCHEMA_VERSION,
        image: ImageSummary::from(image),
        vectors,
        entry_points,
        instructions,
        basic_blocks,
        functions,
        instruction_facts: flow.instruction_facts,
        indirect_targets,
        memory_references: classified.memory_references,
        strings: classified.strings,
        content: classified.content,
        annotations: annotations.clone(),
        diagnostics,
        summary,
    })
}

fn consume_annotations(annotations: &AnnotationFile, usage: &mut AnnotationUsage) {
    for index in 0..annotations.functions.len() {
        usage.consume("function", index);
    }
    for index in 0..annotations.labels.len() {
        usage.consume("label", index);
    }
    for index in 0..annotations.comments.len() {
        usage.consume("comment", index);
    }
    for index in 0..annotations.data_ranges.len() {
        usage.consume("data_range", index);
    }
    for index in 0..annotations.regions.len() {
        usage.consume("region", index);
    }
}

#[cfg(test)]
mod tests {
    use super::{AnalysisError, ClassificationEvidence, ContentKind, analyze};
    use crate::address::VirtualAddress;
    use crate::annotations::{
        AnnotatedDataKind, AnnotationFile, CommentAnnotation, DataRangeAnnotation,
        FunctionAnnotation, LabelAnnotation, RegionAnnotation,
    };
    use crate::emitter;
    use crate::image::{IP12_EXECUTION_BASE, IP12_PROM_SIZE, PromImage};
    use crate::vector::{VECTOR_SLOT_COUNT, VECTOR_SLOT_SIZE};

    #[test]
    fn analysis_closes_direct_and_constant_indirect_reachability() {
        let image = synthetic_image();
        let report = analyze(&image, &AnnotationFile::empty(&image)).unwrap();
        assert!(
            report
                .indirect_targets
                .iter()
                .any(
                    |target| target.instruction == VirtualAddress::new(0xbfc0_021c)
                        && target.targets == [VirtualAddress::new(0xbfc0_0230)]
                )
        );
        assert!(
            report
                .functions
                .iter()
                .any(|function| { function.entry == VirtualAddress::new(0xbfc0_0230) })
        );
        assert!(
            report
                .memory_references
                .iter()
                .any(|reference| { reference.hardware_symbol.as_deref() == Some("CPU_CONFIG") })
        );
        assert!(
            report
                .strings
                .iter()
                .any(|string| string.address == VirtualAddress::new(0xbfc0_0300)
                    && string.value == "test")
        );
    }

    #[test]
    fn strict_annotations_affect_analysis_and_emitted_source() {
        let image = synthetic_image();
        let annotations = AnnotationFile::validate(
            AnnotationFile {
                schema_version: 1,
                image_sha256: image.raw_sha256().to_owned(),
                functions: vec![FunctionAnnotation {
                    address: VirtualAddress::new(0xbfc0_0200),
                    name: Some("reset_entry".to_owned()),
                    description: Some("Synthetic reset entry".to_owned()),
                }],
                labels: vec![LabelAnnotation {
                    address: VirtualAddress::new(0xbfc0_0204),
                    name: "read_config".to_owned(),
                }],
                comments: vec![CommentAnnotation {
                    address: VirtualAddress::new(0xbfc0_0204),
                    text: "Read a synthetic register".to_owned(),
                }],
                data_ranges: vec![DataRangeAnnotation {
                    start: VirtualAddress::new(0xbfc0_0300),
                    end: VirtualAddress::new(0xbfc0_0305),
                    kind: AnnotatedDataKind::String,
                    name: Some("test_text".to_owned()),
                }],
                regions: vec![RegionAnnotation {
                    start: VirtualAddress::new(0xbfc0_0000),
                    end: VirtualAddress::new(0xbfc0_0200),
                    name: "Synthetic vectors".to_owned(),
                }],
            },
            &image,
        )
        .unwrap();
        let report = analyze(&image, &annotations).unwrap();
        assert!(report.content.iter().any(|range| {
            range.kind == ContentKind::String
                && range
                    .evidence
                    .contains(&ClassificationEvidence::Annotation { index: 0 })
        }));
        let source = emitter::emit(&image, &report).unwrap().assembly;
        assert!(source.contains("reset_entry:"));
        assert!(source.contains("read_config:"));
        assert!(source.contains("Read a synthetic register"));
    }

    #[test]
    fn strict_data_cannot_overlap_reachable_code() {
        let image = synthetic_image();
        let mut annotations = AnnotationFile::empty(&image);
        annotations.data_ranges.push(DataRangeAnnotation {
            start: VirtualAddress::new(0xbfc0_0200),
            end: VirtualAddress::new(0xbfc0_0204),
            kind: AnnotatedDataKind::Data,
            name: None,
        });
        let annotations = AnnotationFile::validate(annotations, &image).unwrap();
        assert!(matches!(
            analyze(&image, &annotations).unwrap_err(),
            AnalysisError::ErrorDiagnostics { .. }
        ));
    }

    fn synthetic_image() -> PromImage {
        let mut canonical = vec![0_u8; IP12_PROM_SIZE];
        let vector_target = IP12_EXECUTION_BASE.wrapping_add(0x200).value();
        let jump = (2_u32 << 26) | ((vector_target >> 2) & 0x03ff_ffff);
        for index in 0..VECTOR_SLOT_COUNT {
            write_word(
                &mut canonical,
                index * usize::try_from(VECTOR_SLOT_SIZE).unwrap(),
                jump,
            );
        }
        let words = [
            (0x200, 0x3c08_1fa0),
            (0x204, 0x8d09_0000),
            (0x208, 0x3c04_bfc0),
            (0x20c, 0x3484_0300),
            (0x210, 0x9082_0000),
            (0x214, 0x3c19_bfc0),
            (0x218, 0x3739_0230),
            (0x21c, 0x0320_f809),
            (0x220, 0x0000_0000),
            (0x224, 0x03e0_0008),
            (0x228, 0x0000_0000),
            (0x230, 0x2402_0001),
            (0x234, 0x03e0_0008),
            (0x238, 0x0000_0000),
        ];
        for (offset, word) in words {
            write_word(&mut canonical, offset, word);
        }
        canonical[0x300..0x305].copy_from_slice(b"test\0");
        let (pairs, remainder) = canonical.as_chunks::<2>();
        assert!(remainder.is_empty());
        let raw = pairs
            .iter()
            .flat_map(|[first, second]| [*second, *first])
            .collect();
        PromImage::from_bytes(raw).unwrap()
    }

    fn write_word(bytes: &mut [u8], offset: usize, word: u32) {
        bytes[offset..offset + 4].copy_from_slice(&word.to_be_bytes());
    }
}
