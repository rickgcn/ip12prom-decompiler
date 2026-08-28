//! Whole-image IP12 PROM analysis pipeline and deterministic report model.

mod audit;
mod cfg;
mod classify;
mod dataflow;
mod discovery;
mod function_tables;
mod tables;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::address::{ImageOffset, PhysicalAddress, VirtualAddress};
use crate::annotations::{
    AnnotationError, AnnotationFile, AnnotationUsage, RegionKind,
    RegisterContinuationObservationAnnotation, RelocatedCodeAnnotation, RelocationCopyAnnotation,
    RelocationExecutionAnnotation,
};
use crate::diagnostic::{Diagnostic, Severity};
use crate::image::{IP12_EXECUTION_BASE, ImageError, ImageSummary, PromImage};
use crate::mips::{
    DecodedInstruction, Flow, MemoryAccessKind, MemoryWidth, Register, ValueExpression,
};
use crate::vector::{VectorError, VectorTable};

/// Schema version of the deterministic analysis report.
pub const ANALYSIS_SCHEMA_VERSION: u32 = 4;

/// Schema version of the coverage audit embedded in reports and artifacts.
pub const AUDIT_SCHEMA_VERSION: u32 = 3;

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
    /// A strict analysis-backed annotation does not match recovered evidence.
    #[error("{kind} annotation {index} is not supported by analysis evidence: {reason}")]
    AnnotationEvidence {
        /// Annotation collection.
        kind: &'static str,
        /// Zero-based entry index.
        index: usize,
        /// Failed evidence invariant.
        reason: String,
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

/// Constant-propagation facts after a control transfer's delay slot executes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TransferFacts {
    /// Control-transfer instruction whose delay slot produced this state.
    pub instruction: VirtualAddress,
    /// Architectural delay-slot instruction.
    pub delay_slot: VirtualAddress,
    /// Known non-zero-register constants after the delay-slot write.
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

/// One statically bounded PROM jump-table entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct JumpTableEntry {
    /// Zero-based table index selected by the bounded dispatcher.
    pub index: u32,
    /// Address of the pointer word in the PROM.
    pub location: VirtualAddress,
    /// Pointer value stored in the table before mapping normalization.
    pub raw_target: VirtualAddress,
    /// Equivalent target in the PROM KSEG1 execution mapping.
    pub target: VirtualAddress,
}

/// A compiler-style, bounds-checked PROM jump table.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct JumpTable {
    /// Register-indirect jump instruction that consumes the table entry.
    pub dispatch: VirtualAddress,
    /// Register loaded with the selected target.
    pub target_register: Register,
    /// Register containing the validated zero-based table index.
    pub index_register: Register,
    /// Unsigned immediate comparison that proves the entry count.
    pub bound: VirtualAddress,
    /// Conditional branch that rejects an out-of-range index.
    pub guard: VirtualAddress,
    /// Direct destination used for an out-of-range index.
    pub default_target: VirtualAddress,
    /// Word load that reads the selected table entry.
    pub load: VirtualAddress,
    /// Inclusive address of the first table word.
    pub start: VirtualAddress,
    /// Exclusive address immediately after the final table word.
    pub end: VirtualAddress,
    /// Index-ordered table entries, including duplicate targets.
    pub entries: Vec<JumpTableEntry>,
    /// Distinct normalized case targets in ascending address order.
    pub targets: Vec<VirtualAddress>,
}

/// One entry in a strided PROM function-pointer field.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FunctionPointerTableEntry {
    /// Zero-based structure-row index.
    pub index: u32,
    /// Address of the function-pointer word in the PROM.
    pub location: VirtualAddress,
    /// Pointer value stored in the table before mapping normalization.
    pub raw_target: VirtualAddress,
    /// Equivalent target in the PROM KSEG1 execution mapping.
    pub target: VirtualAddress,
}

/// A strided field of PROM-resident function pointers selected at runtime.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FunctionPointerTable {
    /// Register-indirect call that consumes the selected pointer.
    pub dispatch: VirtualAddress,
    /// Word load that reads the function pointer.
    pub load: VirtualAddress,
    /// Runtime register supplying the row index.
    pub index_register: Register,
    /// Byte distance between corresponding fields in adjacent rows.
    pub stride: u32,
    /// Address of the first function-pointer word.
    pub start: VirtualAddress,
    /// Exclusive end of the complete strided span.
    pub span_end: VirtualAddress,
    /// Row-ordered function-pointer entries.
    pub entries: Vec<FunctionPointerTableEntry>,
    /// Distinct normalized callees in ascending address order.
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
    /// Named masks defined for the exact hardware register.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hardware_bit_fields: Vec<HardwareBitField>,
}

/// One named mask associated with an exact IP12 hardware register.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HardwareBitField {
    /// Platform header symbol for the mask.
    pub name: String,
    /// Bit or multi-bit field mask.
    pub mask: u32,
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
    /// Bytes proven non-executable but not assigned a narrower data structure.
    OpaqueData,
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
    /// Valid instructions occupy a bounded dead fall-through after a terminal transfer.
    DeadFallthroughCode {
        /// First structurally decoded instruction in the dead fall-through.
        root: VirtualAddress,
        /// Reachable transfer whose delay slot precedes `root`.
        after: VirtualAddress,
    },
    /// Bytes belong to a strictly validated runtime-relocated code range.
    RelocatedCode {
        /// Zero-based relocated-code annotation.
        index: usize,
    },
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
    /// An aligned word contains a normalized address inside the PROM map.
    PromPointer {
        /// Normalized PROM target stored in the word.
        target: VirtualAddress,
    },
    /// One or two aligned zero words separate PROM-pointer runs.
    PointerTableSeparator {
        /// Pointer word immediately before the zero entries.
        previous: VirtualAddress,
        /// Pointer word immediately after the zero entries.
        next: VirtualAddress,
    },
    /// Bytes belong to a statically bounded PROM jump table.
    JumpTable {
        /// Register-indirect dispatcher that consumes the table.
        dispatch: VirtualAddress,
    },
    /// Bytes belong to a statically bounded strided function-pointer field.
    FunctionPointerTable {
        /// Register-indirect call that consumes the selected pointer.
        dispatch: VirtualAddress,
    },
    /// A propagated register constant points at the bytes.
    ConstantAddress {
        /// Instruction receiving the known input state.
        from: VirtualAddress,
    },
    /// A propagated register constant after a transfer delay slot points at the bytes.
    PostDelayConstantAddress {
        /// Control-transfer instruction owning the observed delay slot.
        from: VirtualAddress,
    },
    /// A referenced printable NUL-terminated sequence was found.
    StringHeuristic,
    /// A printable NUL-terminated string follows another string in an aligned pool.
    StringPoolNeighbor {
        /// Previous identified string in the pool.
        after: VirtualAddress,
    },
    /// Strictly validated non-executable region contains the bytes.
    NonExecutableRegion {
        /// Zero-based region annotation.
        index: usize,
    },
    /// A sufficiently long uniform fill run was found.
    FillPattern {
        /// Repeated byte.
        byte: u8,
    },
    /// Uniform bytes align a terminated code island to later classified content.
    CodeAlignment {
        /// Transfer or exception instruction terminating the preceding island.
        after: VirtualAddress,
        /// First classified address after the fill.
        before: VirtualAddress,
    },
    /// Uniform bytes align a terminated string to the next classified object.
    StringAlignment {
        /// First classified address after the fill.
        before: VirtualAddress,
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

/// Byte and range totals for one final content classification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ContentCoverage {
    /// Classification represented by this row.
    pub kind: ContentKind,
    /// Number of image bytes with this classification.
    pub bytes: usize,
    /// Number of consolidated ranges with this classification.
    pub ranges: usize,
}

/// Classification-evidence category used by the coverage audit.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassificationEvidenceKind {
    /// Validated fixed-vector membership.
    FirmwareVector,
    /// Control-flow reachability.
    ReachableCode,
    /// Structurally decoded dead fall-through code.
    DeadFallthroughCode,
    /// Validated runtime-relocated code evidence.
    RelocatedCode,
    /// Strict external annotation.
    Annotation,
    /// Constant-derived memory reference.
    MemoryReference,
    /// Aligned PROM pointer word.
    PromPointer,
    /// Short zero entries between PROM-pointer runs.
    PointerTableSeparator,
    /// Statically bounded PROM jump-table membership.
    JumpTable,
    /// Strided PROM function-pointer-table membership.
    FunctionPointerTable,
    /// Propagated constant address.
    ConstantAddress,
    /// Constant address established by a control transfer's delay slot.
    PostDelayConstantAddress,
    /// Printable NUL-terminated string recognition.
    StringHeuristic,
    /// Aligned adjacency within an identified string pool.
    StringPoolNeighbor,
    /// Validated non-executable region fallback.
    NonExecutableRegion,
    /// Uniform fill recognition.
    FillPattern,
    /// Alignment between terminated and reachable code.
    CodeAlignment,
    /// Alignment after a terminated string.
    StringAlignment,
}

/// Byte and range totals supported by one evidence category.
///
/// Evidence categories may overlap, so `bytes` values are not additive across
/// rows.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClassificationEvidenceCoverage {
    /// Evidence category represented by this row.
    pub kind: ClassificationEvidenceKind,
    /// Number of bytes carrying at least one item in this category.
    pub bytes: usize,
    /// Number of consolidated ranges carrying this category.
    pub ranges: usize,
}

/// Function-entry evidence category used by the coverage audit.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryPointSourceKind {
    /// Reset vector zero.
    ResetVector,
    /// Another fixed firmware vector.
    FirmwareVector,
    /// Direct call instruction.
    DirectCall,
    /// Constant-resolved indirect call.
    IndirectCall,
    /// Branch-and-link instruction.
    BranchAndLink,
    /// Strict function annotation.
    Annotation,
}

/// Function-entry totals supported by one source category.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EntryPointSourceCoverage {
    /// Source category represented by this row.
    pub kind: EntryPointSourceKind,
    /// Number of distinct entries carrying this source category.
    pub entry_points: usize,
    /// Number of individual source records in this category.
    pub evidence_records: usize,
}

/// Current disposition of one register-indirect control transfer.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndirectTransferDisposition {
    /// A non-return jump or call has at least one constant-resolved target.
    Resolved,
    /// A validated runtime-relocated code annotation resolves the transfer.
    RelocatedCode,
    /// A constant target is proven but lies outside the PROM execution map.
    External,
    /// An architectural or statically proven saved-return-address jump.
    Return,
    /// A firmware vector consumes a saved continuation address.
    SavedContinuation,
    /// An R3000 exception restore jumps to the saved EPC and executes `rfe`.
    ExceptionReturn,
    /// A call target is loaded from a non-static stack, RAM, or object field.
    DynamicCall,
    /// A non-return indirect jump has no proven target.
    UnresolvedJump,
    /// An indirect call has no proven target.
    UnresolvedCall,
}

/// Objective evidence supporting an indirect-transfer disposition.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IndirectTransferEvidence {
    /// Transfer uses the architectural return-address register directly.
    ArchitecturalReturn,
    /// Fixed-point constant propagation produced the target set.
    ConstantPropagation,
    /// A compiler-style bounds-checked jump table produced the target set.
    JumpTable {
        /// First table word.
        start: VirtualAddress,
        /// Unsigned immediate comparison proving the entry count.
        bound: VirtualAddress,
        /// Conditional out-of-range branch.
        guard: VirtualAddress,
    },
    /// A validated strided PROM function-pointer field produced the callees.
    FunctionPointerTable {
        /// First function-pointer word.
        start: VirtualAddress,
        /// Byte distance between adjacent structure rows.
        stride: u32,
        /// Number of validated structure rows.
        entries: usize,
    },
    /// A strict register-continuation annotation produced the target.
    RegisterContinuationAnnotation {
        /// Zero-based strict annotation index.
        index: usize,
    },
    /// A strict relocated-code annotation identifies the transfer into copied code.
    RelocatedCodeEntry {
        /// Zero-based strict annotation index.
        index: usize,
        /// Runtime destination of the copied code.
        destination: VirtualAddress,
    },
    /// A strict relocated-code annotation identifies its terminal continuation.
    RelocatedCodeTerminal {
        /// Zero-based strict annotation index.
        index: usize,
        /// PROM continuation reached after the copied code finishes.
        continuation: VirtualAddress,
    },
    /// An earlier exact register copy preserves `$ra` across nested calls.
    SavedReturnAddress {
        /// Instruction that copies `$ra` into the transfer register.
        save: VirtualAddress,
    },
    /// A guarded firmware-vector handoff consumes and clears a saved continuation.
    SavedContinuation {
        /// Branch that rejects a zero continuation.
        guard: VirtualAddress,
        /// Instruction copying the continuation into the jump register.
        handoff: VirtualAddress,
        /// Register holding the saved continuation.
        source_register: Register,
        /// Delay-slot instruction that clears the saved continuation.
        clear: VirtualAddress,
    },
    /// A restored exception PC is consumed by a jump whose delay slot is `rfe`.
    ExceptionReturn {
        /// Word load restoring the exception PC.
        restore: VirtualAddress,
        /// `rfe` delay-slot instruction.
        rfe: VirtualAddress,
    },
    /// A word load supplies a call target from a non-static memory location.
    DynamicFunctionPointerLoad {
        /// Word-load instruction defining the call-target register.
        load: VirtualAddress,
        /// Base register used by the load.
        base_register: Register,
        /// Signed byte displacement used by the load.
        displacement: i16,
        /// Exact non-PROM source addresses known by constant propagation.
        source_addresses: Vec<VirtualAddress>,
    },
    /// All exact raw targets lie outside the PROM mappings.
    ExternalConstant,
}

/// Audit record for one register-indirect control transfer.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IndirectTransferRecord {
    /// Address of the transfer instruction.
    pub instruction: VirtualAddress,
    /// Register supplying the transfer target.
    pub target_register: Register,
    /// Canonical GNU name of the target register.
    pub target_register_name: String,
    /// Evidence-backed transfer category.
    pub disposition: IndirectTransferDisposition,
    /// Objective evidence supporting `disposition`.
    pub evidence: Vec<IndirectTransferEvidence>,
    /// Constant-resolved targets, when available.
    pub targets: Vec<VirtualAddress>,
    /// Constant target values before PROM mapping normalization.
    pub raw_targets: Vec<VirtualAddress>,
    /// Raw PROM values rejected because strict evidence marks them non-executable.
    pub rejected_non_executable_targets: Vec<VirtualAddress>,
    /// Other PROM addresses known in registers on entry to the transfer.
    pub live_prom_constants: Vec<PromConstantObservation>,
    /// PROM constants known after the architectural delay slot executes.
    pub post_delay_prom_constants: Vec<PromConstantObservation>,
}

/// One observed propagated register constant that resolves into the PROM image.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct PromConstantObservation {
    /// Instruction whose input state carries the constant.
    pub instruction: VirtualAddress,
    /// Register carrying the value.
    pub register: Register,
    /// Original 32-bit value before mapping normalization.
    pub value: u32,
    /// Equivalent address in the PROM KSEG1 execution mapping.
    pub target: VirtualAddress,
}

/// One aligned image word whose value maps back into the PROM.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PromPointerWord {
    /// Address of the pointer word in the PROM.
    pub location: VirtualAddress,
    /// Original 32-bit pointer value before mapping normalization.
    pub value: u32,
    /// Equivalent target in the PROM KSEG1 execution mapping.
    pub target: VirtualAddress,
    /// Current classification of the pointer word.
    pub source_kind: ContentKind,
    /// Current classification of the target byte.
    pub target_kind: ContentKind,
    /// Big-endian word at an aligned target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_word: Option<u32>,
    /// Whether the aligned target word is a valid MIPS-I instruction.
    pub target_instruction_valid: bool,
    /// Target mnemonic when the first word is a valid instruction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_mnemonic: Option<String>,
}

/// One store that writes a propagated PROM address into runtime memory.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PromAddressStore {
    /// Store instruction.
    pub instruction: VirtualAddress,
    /// General-purpose register supplying the stored value.
    pub source_register: Register,
    /// Canonical GNU name of the source register.
    pub source_register_name: String,
    /// Original 32-bit stored value before mapping normalization.
    pub value: u32,
    /// Equivalent address in the PROM KSEG1 execution mapping.
    pub target: VirtualAddress,
    /// Constant-derived destination addresses for the store.
    pub destinations: Vec<VirtualAddress>,
}

/// Printable NUL-terminated sequence found inside unknown bytes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UnknownStringCandidate {
    /// First printable byte.
    pub address: VirtualAddress,
    /// Printable byte count excluding the terminator.
    pub length: usize,
    /// Candidate ASCII value.
    pub value: String,
}

/// Objective byte and decoding profile for one unknown content range.
///
/// Decodability alone is not evidence that the range contains code. These
/// measurements support later review without changing classification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UnknownRangeProfile {
    /// Inclusive range start.
    pub start: VirtualAddress,
    /// Exclusive range end.
    pub end: VirtualAddress,
    /// Total bytes in the range.
    pub bytes: usize,
    /// Big-endian word at a word-aligned range start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_word: Option<u32>,
    /// Mnemonic when the aligned range start is a valid instruction.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_mnemonic: Option<String>,
    /// Whether the aligned range start is a conventional stack-frame allocation.
    pub starts_with_stack_frame: bool,
    /// Whether the preceding transfer word is `jr $ra` with one delay word.
    pub preceded_by_return: bool,
    /// Whether the preceding transfer word is an unconditional jump with one delay word.
    pub preceded_by_unconditional_transfer: bool,
    /// Complete aligned words wholly contained by the range.
    pub aligned_words: usize,
    /// Aligned words accepted by the MIPS-I decoder.
    pub valid_mips_words: usize,
    /// Valid words with control-transfer semantics.
    pub control_transfer_words: usize,
    /// Valid `jr $ra` words.
    pub return_words: usize,
    /// Conventional negative `addiu $sp, $sp, immediate` frame allocations.
    pub stack_frame_words: usize,
    /// Aligned words that normalize to an address inside the PROM.
    pub prom_pointer_words: usize,
    /// Zero-valued bytes.
    pub zero_bytes: usize,
    /// `0xff` bytes.
    pub ff_bytes: usize,
    /// Printable or whitespace ASCII bytes.
    pub printable_ascii_bytes: usize,
    /// Instruction-entry observations of propagated constants in this range.
    pub constant_observations: Vec<PromConstantObservation>,
    /// Printable NUL-terminated sequences found in the range.
    pub string_candidates: Vec<UnknownStringCandidate>,
}

/// Aggregate and per-instruction indirect-transfer audit.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IndirectTransferCoverage {
    /// Number of register-indirect jump and call instructions.
    pub total: usize,
    /// Number of resolved non-return transfers.
    pub resolved: usize,
    /// Number of transfers into strictly validated relocated code.
    pub relocated_code: usize,
    /// Number of constant-resolved targets outside the PROM execution map.
    pub external: usize,
    /// Number of architectural and proven saved-return-address jumps.
    pub returns: usize,
    /// Number of guarded firmware-vector continuation handoffs.
    pub saved_continuations: usize,
    /// Number of R3000 exception returns ending in `rfe`.
    pub exception_returns: usize,
    /// Number of calls through non-static stack, RAM, or object fields.
    pub dynamic_calls: usize,
    /// Number of unresolved non-return jumps.
    pub unresolved_jumps: usize,
    /// Number of unresolved calls.
    pub unresolved_calls: usize,
    /// Stable address-ordered transfer records.
    pub records: Vec<IndirectTransferRecord>,
}

/// Counts of strict annotations supplied to an analysis.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AnnotationCoverage {
    /// Function annotations.
    pub functions: usize,
    /// Pointer-backed non-function code seeds.
    pub code_seeds: usize,
    /// Runtime-relocated code annotations.
    pub relocated_code: usize,
    /// Register-preserved asynchronous continuation annotations.
    pub register_continuations: usize,
    /// Label annotations.
    pub labels: usize,
    /// Comment annotations.
    pub comments: usize,
    /// Data-range annotations.
    pub data_ranges: usize,
    /// Named region annotations.
    pub regions: usize,
}

/// Deterministic coverage and evidence audit for one analysis.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AnalysisAudit {
    /// Audit schema version.
    pub schema_version: u32,
    /// Required image size in bytes.
    pub image_bytes: usize,
    /// Bytes represented by the complete content map.
    pub mapped_bytes: usize,
    /// Bytes with a classification other than [`ContentKind::Unknown`].
    pub classified_bytes: usize,
    /// Bytes still lacking classification evidence.
    pub unknown_bytes: usize,
    /// Whether the content map spans the image exactly once.
    pub complete_content_map: bool,
    /// Whether every byte has a non-unknown classification.
    pub fully_classified: bool,
    /// Final content-classification totals.
    pub content: Vec<ContentCoverage>,
    /// Classification-evidence totals.
    pub classification_evidence: Vec<ClassificationEvidenceCoverage>,
    /// Function-entry source totals.
    pub entry_point_sources: Vec<EntryPointSourceCoverage>,
    /// Indirect control-transfer audit.
    pub indirect_transfers: IndirectTransferCoverage,
    /// Statically recovered jump-table totals.
    pub jump_tables: JumpTableCoverage,
    /// Statically recovered strided function-pointer-table totals.
    pub function_pointer_tables: FunctionPointerTableCoverage,
    /// Strict annotation counts.
    pub annotations: AnnotationCoverage,
    /// Stores that place PROM addresses into runtime memory.
    pub prom_address_stores: Vec<PromAddressStore>,
    /// Aligned image words whose values map back into the PROM.
    pub prom_pointer_words: Vec<PromPointerWord>,
    /// Address-ordered profiles for every unknown range.
    pub unknown_ranges: Vec<UnknownRangeProfile>,
}

/// Aggregate coverage for statically recovered jump tables.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct JumpTableCoverage {
    /// Number of independently validated dispatch tables.
    pub tables: usize,
    /// Number of index-addressable table entries, including duplicates.
    pub entries: usize,
    /// Number of distinct PROM case targets across all tables.
    pub unique_targets: usize,
    /// Number of table bytes covered by exact bounds.
    pub bytes: usize,
}

/// Aggregate coverage for strided PROM function-pointer fields.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FunctionPointerTableCoverage {
    /// Number of independently validated strided fields.
    pub tables: usize,
    /// Number of validated function-pointer entries, including duplicates.
    pub entries: usize,
    /// Number of distinct PROM callees across all fields.
    pub unique_targets: usize,
    /// Number of pointer bytes covered by exact evidence.
    pub bytes: usize,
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
    /// Number of statically recovered jump tables.
    pub jump_table_count: usize,
    /// Number of statically recovered strided function-pointer fields.
    pub function_pointer_table_count: usize,
    /// Number of unresolved non-return indirect transfers.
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
    /// Register facts after architectural delay slots execute.
    pub transfer_facts: Vec<TransferFacts>,
    /// Constant-resolved indirect transfers.
    pub indirect_targets: Vec<IndirectTarget>,
    /// Statically bounded PROM jump tables.
    pub jump_tables: Vec<JumpTable>,
    /// Statically bounded strided PROM function-pointer fields.
    pub function_pointer_tables: Vec<FunctionPointerTable>,
    /// Constant-derived memory references.
    pub memory_references: Vec<MemoryReference>,
    /// Referenced or annotated ASCII strings.
    pub strings: Vec<IdentifiedString>,
    /// Complete, non-overlapping PROM byte map.
    pub content: Vec<ContentRange>,
    /// Deterministic coverage and evidence audit.
    pub audit: AnalysisAudit,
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

struct ControlFlowRecovery {
    discovered: discovery::DiscoveryResult,
    flow: dataflow::DataflowResult,
    jump_tables: Vec<JumpTable>,
    function_pointer_tables: Vec<FunctionPointerTable>,
    resolved_targets: BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>>,
}

fn recover_control_flow(
    image: &PromImage,
    vectors: &VectorTable,
    annotations: &AnnotationFile,
) -> Result<ControlFlowRecovery, AnalysisError> {
    let mut resolved_targets: BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>> = annotations
        .register_continuations
        .iter()
        .fold(BTreeMap::new(), |mut targets, annotation| {
            targets
                .entry(annotation.transfer)
                .or_default()
                .insert(annotation.address);
            targets
        });
    loop {
        let discovered = discovery::discover(image, vectors, annotations, &resolved_targets)?;
        let flow = dataflow::propagate(image, &discovered, annotations)?;
        let jump_tables = tables::recover(image, annotations, &discovered.instructions);
        let function_pointer_tables = function_tables::recover(
            image,
            annotations,
            &discovered.instructions,
            &flow.instruction_facts,
        );
        let mut changed = false;
        for (instruction, targets) in &flow.indirect_targets {
            let known = resolved_targets.entry(*instruction).or_default();
            let previous = known.len();
            known.extend(targets);
            changed |= known.len() != previous;
        }
        for table in &jump_tables {
            let known = resolved_targets.entry(table.dispatch).or_default();
            let previous = known.len();
            known.extend(table.targets.iter().copied());
            changed |= known.len() != previous;
        }
        for table in &function_pointer_tables {
            let known = resolved_targets.entry(table.dispatch).or_default();
            let previous = known.len();
            known.extend(table.targets.iter().copied());
            changed |= known.len() != previous;
        }
        if !changed {
            return Ok(ControlFlowRecovery {
                discovered,
                flow,
                jump_tables,
                function_pointer_tables,
                resolved_targets,
            });
        }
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
    let ControlFlowRecovery {
        discovered,
        flow,
        jump_tables,
        function_pointer_tables,
        resolved_targets,
    } = recover_control_flow(image, &vectors, annotations)?;

    validate_relocated_code_evidence(image, annotations, &discovered, &flow)?;
    validate_register_continuation_evidence(image, annotations, &discovered, &flow)?;
    validate_non_executable_region_evidence(image, annotations, &discovered)?;

    let (mut basic_blocks, functions) = cfg::build(&discovered, annotations, &resolved_targets);
    cfg::assign_function_membership(&mut basic_blocks, &functions);
    let classified = classify::classify(
        image,
        &vectors,
        annotations,
        &discovered,
        &flow,
        &jump_tables,
        &function_pointer_tables,
    );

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
    let indirect_targets: Vec<IndirectTarget> = resolved_targets
        .into_iter()
        .map(|(instruction, targets)| IndirectTarget {
            instruction,
            targets: targets.into_iter().collect(),
        })
        .collect();
    let audit = audit::build(audit::AuditInput {
        image,
        content: &classified.content,
        entry_points: &entry_points,
        instructions: &instructions,
        instruction_facts: &flow.instruction_facts,
        transfer_facts: &flow.transfer_facts,
        raw_indirect_targets: &flow.raw_indirect_targets,
        indirect_targets: &indirect_targets,
        jump_tables: &jump_tables,
        function_pointer_tables: &function_pointer_tables,
        memory_references: &classified.memory_references,
        annotations,
    });
    let unresolved_indirect_count =
        audit.indirect_transfers.unresolved_jumps + audit.indirect_transfers.unresolved_calls;
    let summary = AnalysisSummary {
        instruction_count: instructions.len(),
        basic_block_count: basic_blocks.len(),
        function_count: functions.len(),
        memory_reference_count: classified.memory_references.len(),
        string_count: classified.strings.len(),
        jump_table_count: jump_tables.len(),
        function_pointer_table_count: function_pointer_tables.len(),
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
        transfer_facts: flow.transfer_facts,
        indirect_targets,
        jump_tables,
        function_pointer_tables,
        memory_references: classified.memory_references,
        strings: classified.strings,
        content: classified.content,
        audit,
        annotations: annotations.clone(),
        diagnostics,
        summary,
    })
}

fn validate_non_executable_region_evidence(
    image: &PromImage,
    annotations: &AnnotationFile,
    discovered: &discovery::DiscoveryResult,
) -> Result<(), AnalysisError> {
    for (index, region) in annotations.regions.iter().enumerate() {
        if region.kind != RegionKind::NonExecutable {
            continue;
        }
        if !region.start.is_word_aligned() || !region.end.is_word_aligned() {
            return Err(region_evidence_error(
                index,
                "non-executable boundaries are not word aligned",
            ));
        }
        if discovered
            .instructions
            .range(region.start..region.end)
            .next()
            .is_some()
        {
            return Err(region_evidence_error(
                index,
                "discovered instructions overlap the non-executable region",
            ));
        }
        if annotations
            .functions
            .iter()
            .any(|entry| entry.address >= region.start && entry.address < region.end)
            || annotations
                .code_seeds
                .iter()
                .any(|entry| entry.address >= region.start && entry.address < region.end)
            || annotations
                .register_continuations
                .iter()
                .any(|entry| entry.address >= region.start && entry.address < region.end)
            || annotations
                .relocated_code
                .iter()
                .any(|entry| entry.source_start < region.end && entry.source_end > region.start)
        {
            return Err(region_evidence_error(
                index,
                "a strict code annotation overlaps the non-executable region",
            ));
        }
        if discovered.instructions.values().any(|instruction| {
            instruction
                .flow
                .direct_target()
                .is_some_and(|target| target >= region.start && target < region.end)
        }) {
            return Err(region_evidence_error(
                index,
                "a direct control-flow target enters the non-executable region",
            ));
        }
        validate_non_executable_boundary(index, region.start, image, discovered)?;
        validate_non_executable_pointer_prefix(index, region.start, region.end, image)?;
    }
    Ok(())
}

fn validate_non_executable_boundary(
    index: usize,
    start: VirtualAddress,
    image: &PromImage,
    discovered: &discovery::DiscoveryResult,
) -> Result<(), AnalysisError> {
    let Some((last_address, _)) = discovered.instructions.range(..start).next_back() else {
        return Err(region_evidence_error(
            index,
            "non-executable region has no preceding code boundary",
        ));
    };
    let code_end = last_address.wrapping_add(4);
    let gap = start.value().wrapping_sub(code_end.value());
    if gap > 64 {
        return Err(region_evidence_error(
            index,
            "non-executable region is too far from preceding code",
        ));
    }
    let terminal = last_address.wrapping_add_signed(-4);
    let terminal_flow = discovered
        .instructions
        .get(&terminal)
        .map(|instruction| &instruction.flow);
    if !matches!(
        terminal_flow,
        Some(Flow::DirectJump { .. } | Flow::IndirectJump { .. })
    ) {
        return Err(region_evidence_error(
            index,
            "preceding code does not end in a transfer and delay slot",
        ));
    }
    let start_offset = code_end.value().wrapping_sub(IP12_EXECUTION_BASE.value());
    let end_offset = start.value().wrapping_sub(IP12_EXECUTION_BASE.value());
    let gap_bytes = &image.canonical().bytes()[usize::try_from(start_offset)
        .expect("PROM offset fits")
        ..usize::try_from(end_offset).expect("PROM offset fits")];
    if !gap_bytes.is_empty()
        && !gap_bytes
            .iter()
            .all(|byte| *byte == gap_bytes[0] && matches!(*byte, 0x00 | 0xff))
    {
        return Err(region_evidence_error(
            index,
            "bytes between code and non-executable region are not uniform fill",
        ));
    }
    Ok(())
}

fn validate_non_executable_pointer_prefix(
    index: usize,
    start: VirtualAddress,
    end: VirtualAddress,
    image: &PromImage,
) -> Result<(), AnalysisError> {
    let words = usize::try_from((end.value() - start.value()).min(64) / 4)
        .expect("validated region prefix fits");
    let base = start.value().wrapping_sub(IP12_EXECUTION_BASE.value());
    let pointer_count = (0..words)
        .filter(|word_index| {
            let byte_offset = u32::try_from(word_index * 4).expect("prefix offset fits");
            image
                .canonical()
                .read_word(ImageOffset::new(base + byte_offset))
                .ok()
                .and_then(|word| image.execution_address(VirtualAddress::new(word)))
                .is_some_and(VirtualAddress::is_word_aligned)
        })
        .count();
    if pointer_count < 4 {
        return Err(region_evidence_error(
            index,
            "region prefix does not contain at least four aligned PROM pointers",
        ));
    }
    Ok(())
}

fn region_evidence_error(index: usize, reason: impl Into<String>) -> AnalysisError {
    AnalysisError::AnnotationEvidence {
        kind: "region",
        index,
        reason: reason.into(),
    }
}

fn validate_relocated_code_evidence(
    image: &PromImage,
    annotations: &AnnotationFile,
    discovered: &discovery::DiscoveryResult,
    flow: &dataflow::DataflowResult,
) -> Result<(), AnalysisError> {
    for (index, annotation) in annotations.relocated_code.iter().enumerate() {
        validate_relocated_source(index, annotation, discovered)?;
        match &annotation.copy {
            RelocationCopyAnnotation::Loop { load, store, bound } => {
                validate_relocated_loop_copy(
                    index, annotation, *load, *store, image, discovered, flow,
                )?;
                validate_relocated_bound(index, annotation, *bound, image, discovered, flow)?;
            }
            RelocationCopyAnnotation::ExplicitWords { pairs } => {
                validate_relocated_explicit_copy(
                    index, annotation, pairs, image, discovered, flow,
                )?;
            }
        }
        validate_relocated_execution(index, annotation, image, discovered, flow)?;
    }
    Ok(())
}

fn validate_relocated_source(
    index: usize,
    annotation: &RelocatedCodeAnnotation,
    discovered: &discovery::DiscoveryResult,
) -> Result<(), AnalysisError> {
    let source_bytes = annotation.source_end.value() - annotation.source_start.value();
    if source_bytes < 8
        || annotation
            .destination_start
            .value()
            .checked_add(source_bytes)
            .is_none()
    {
        return Err(relocated_code_error(
            index,
            "source is shorter than a transfer pair or destination range wraps",
        ));
    }
    let mut address = annotation.source_start;
    while address < annotation.source_end {
        if !discovered.instructions.contains_key(&address) {
            return Err(relocated_code_error(
                index,
                format!("source word {address} is not reachable decoded code"),
            ));
        }
        address = address.wrapping_add(4);
    }
    Ok(())
}

fn validate_relocated_loop_copy(
    index: usize,
    annotation: &RelocatedCodeAnnotation,
    copy_load: VirtualAddress,
    copy_store: VirtualAddress,
    image: &PromImage,
    discovered: &discovery::DiscoveryResult,
    flow: &dataflow::DataflowResult,
) -> Result<(), AnalysisError> {
    let load = discovered
        .instructions
        .get(&copy_load)
        .and_then(|instruction| instruction.memory)
        .filter(|memory| memory.kind == MemoryAccessKind::Load && memory.width == MemoryWidth::Word)
        .ok_or_else(|| relocated_code_error(index, "copy_load is not a reachable word load"))?;
    let load_matches = load.data_register.is_some()
        && flow.memory_targets.get(&copy_load).is_some_and(|targets| {
            targets
                .iter()
                .any(|target| image.execution_address(*target) == Some(annotation.source_start))
        });
    if !load_matches {
        return Err(relocated_code_error(
            index,
            "copy_load does not address source_start",
        ));
    }

    let store = discovered
        .instructions
        .get(&copy_store)
        .and_then(|instruction| instruction.memory)
        .filter(|memory| {
            memory.kind == MemoryAccessKind::Store && memory.width == MemoryWidth::Word
        })
        .ok_or_else(|| relocated_code_error(index, "copy_store is not a reachable word store"))?;
    let store_matches = store.data_register == load.data_register
        && flow
            .memory_targets
            .get(&copy_store)
            .is_some_and(|targets| targets.contains(&annotation.destination_start));
    if !store_matches {
        return Err(relocated_code_error(
            index,
            "copy_store does not write the loaded word to destination_start",
        ));
    }
    Ok(())
}

fn validate_relocated_explicit_copy(
    index: usize,
    annotation: &RelocatedCodeAnnotation,
    pairs: &[crate::annotations::RelocationWordCopyAnnotation],
    image: &PromImage,
    discovered: &discovery::DiscoveryResult,
    flow: &dataflow::DataflowResult,
) -> Result<(), AnalysisError> {
    let source_bytes = annotation.source_end.value() - annotation.source_start.value();
    if pairs.len().checked_mul(4) != usize::try_from(source_bytes).ok() {
        return Err(relocated_code_error(
            index,
            "explicit word-copy count does not cover the source range exactly",
        ));
    }
    for (word_index, pair) in pairs.iter().enumerate() {
        validate_relocated_word_copy(index, annotation, pair, word_index, image, discovered, flow)?;
    }
    Ok(())
}

fn validate_relocated_word_copy(
    index: usize,
    annotation: &RelocatedCodeAnnotation,
    pair: &crate::annotations::RelocationWordCopyAnnotation,
    word_index: usize,
    image: &PromImage,
    discovered: &discovery::DiscoveryResult,
    flow: &dataflow::DataflowResult,
) -> Result<(), AnalysisError> {
    let byte_offset = u32::try_from(word_index.checked_mul(4).expect("word offset fits"))
        .expect("relocated source length fits in u32");
    let source = annotation.source_start.wrapping_add(byte_offset);
    let destination = annotation.destination_start.wrapping_add(byte_offset);
    let load_address = pair.load;
    let store_address = pair.store;
    let load = discovered
        .instructions
        .get(&load_address)
        .and_then(|instruction| instruction.memory)
        .filter(|memory| {
            memory.kind == MemoryAccessKind::Load && memory.width == MemoryWidth::Word
        });
    let store = discovered
        .instructions
        .get(&store_address)
        .and_then(|instruction| instruction.memory)
        .filter(|memory| {
            memory.kind == MemoryAccessKind::Store && memory.width == MemoryWidth::Word
        });
    let supported = load.zip(store).is_some_and(|(load, store)| {
        load.data_register.is_some()
            && load.data_register == store.data_register
            && flow
                .memory_targets
                .get(&load_address)
                .is_some_and(|targets| {
                    targets
                        .iter()
                        .any(|target| image.execution_address(*target) == Some(source))
                })
            && flow
                .memory_targets
                .get(&store_address)
                .is_some_and(|targets| targets.contains(&destination))
    });
    if !supported {
        return Err(relocated_code_error(
            index,
            format!(
                "word-copy pair {load_address}/{store_address} does not establish {source} -> {destination}"
            ),
        ));
    }
    Ok(())
}

fn validate_relocated_bound(
    index: usize,
    annotation: &RelocatedCodeAnnotation,
    copy_bound: VirtualAddress,
    image: &PromImage,
    discovered: &discovery::DiscoveryResult,
    flow: &dataflow::DataflowResult,
) -> Result<(), AnalysisError> {
    let instruction = discovered
        .instructions
        .get(&copy_bound)
        .ok_or_else(|| relocated_code_error(index, "copy_bound is not reachable code"))?;
    let registers = match instruction.register_write.map(|write| write.expression) {
        Some(ValueExpression::SetLessThan { left, right, .. }) => [left, right],
        _ => {
            return Err(relocated_code_error(
                index,
                "copy_bound is not a register comparison",
            ));
        }
    };
    let supported = flow
        .instruction_facts
        .iter()
        .find(|fact| fact.address == copy_bound)
        .is_some_and(|fact| {
            fact.constants.iter().any(|constant| {
                registers.contains(&constant.register)
                    && image.execution_address(VirtualAddress::new(constant.value))
                        == Some(annotation.source_end)
            })
        });
    if !supported {
        return Err(relocated_code_error(
            index,
            "copy_bound does not compare against source_end",
        ));
    }
    Ok(())
}

fn validate_relocated_execution(
    index: usize,
    annotation: &RelocatedCodeAnnotation,
    image: &PromImage,
    discovered: &discovery::DiscoveryResult,
    flow: &dataflow::DataflowResult,
) -> Result<(), AnalysisError> {
    match &annotation.execution {
        RelocationExecutionAnnotation::IndirectTransfer {
            transfer,
            continuation,
        } => validate_relocated_transfer(
            index,
            annotation,
            *transfer,
            *continuation,
            image,
            discovered,
            flow,
        ),
        RelocationExecutionAnnotation::ExceptionVector => {
            validate_relocated_exception_vector(index, annotation, image, discovered, flow)
        }
    }
}

fn validate_relocated_transfer(
    index: usize,
    annotation: &RelocatedCodeAnnotation,
    transfer_address: VirtualAddress,
    continuation: VirtualAddress,
    image: &PromImage,
    discovered: &discovery::DiscoveryResult,
    flow: &dataflow::DataflowResult,
) -> Result<(), AnalysisError> {
    let transfer = discovered
        .instructions
        .get(&transfer_address)
        .ok_or_else(|| relocated_code_error(index, "transfer is not reachable code"))?;
    let enters_destination = matches!(transfer.flow, Flow::IndirectJump { .. })
        && flow
            .raw_indirect_targets
            .get(&transfer_address)
            .is_some_and(|targets| targets.contains(&annotation.destination_start));
    if !enters_destination {
        return Err(relocated_code_error(
            index,
            "transfer does not jump to destination_start",
        ));
    }

    let terminal = VirtualAddress::new(annotation.source_end.value() - 8);
    let continuation_register = match discovered
        .instructions
        .get(&terminal)
        .map(|instruction| &instruction.flow)
    {
        Some(Flow::IndirectJump { register }) => *register,
        _ => {
            return Err(relocated_code_error(
                index,
                "relocated source does not end in an indirect jump and delay slot",
            ));
        }
    };
    let supported = flow
        .transfer_facts
        .iter()
        .find(|fact| fact.instruction == transfer_address)
        .is_some_and(|fact| {
            fact.constants.iter().any(|constant| {
                constant.register == continuation_register
                    && image.execution_address(VirtualAddress::new(constant.value))
                        == Some(continuation)
            })
        });
    if !supported {
        return Err(relocated_code_error(
            index,
            format!(
                "post-delay {} does not contain continuation in {}",
                transfer_address.wrapping_add(4),
                continuation_register.name()
            ),
        ));
    }
    if !discovered.instructions.contains_key(&continuation) {
        return Err(relocated_code_error(
            index,
            "continuation is not reachable decoded code",
        ));
    }
    Ok(())
}

fn validate_relocated_exception_vector(
    index: usize,
    annotation: &RelocatedCodeAnnotation,
    image: &PromImage,
    discovered: &discovery::DiscoveryResult,
    flow: &dataflow::DataflowResult,
) -> Result<(), AnalysisError> {
    if !matches!(
        annotation.destination_start.value(),
        0x8000_0000 | 0x8000_0080
    ) {
        return Err(relocated_code_error(
            index,
            "exception-vector destination is not an R3000 vector address",
        ));
    }
    let terminal = VirtualAddress::new(annotation.source_end.value() - 8);
    let transfer = discovered
        .instructions
        .get(&terminal)
        .ok_or_else(|| relocated_code_error(index, "exception-vector stub has no transfer"))?;
    let target_is_prom = matches!(
        transfer.flow,
        Flow::DirectJump { .. } | Flow::IndirectJump { .. }
    ) && flow.indirect_targets.get(&terminal).is_some_and(|targets| {
        targets
            .iter()
            .any(|target| image.execution_address(*target).is_some())
    });
    if !target_is_prom {
        return Err(relocated_code_error(
            index,
            "exception-vector stub does not end in a resolved PROM jump and delay slot",
        ));
    }
    Ok(())
}

fn relocated_code_error(index: usize, reason: impl Into<String>) -> AnalysisError {
    AnalysisError::AnnotationEvidence {
        kind: "relocated_code",
        index,
        reason: reason.into(),
    }
}

fn validate_register_continuation_evidence(
    image: &PromImage,
    annotations: &AnnotationFile,
    discovered: &discovery::DiscoveryResult,
    flow: &dataflow::DataflowResult,
) -> Result<(), AnalysisError> {
    for (index, annotation) in annotations.register_continuations.iter().enumerate() {
        let constants = match &annotation.observation {
            RegisterContinuationObservationAnnotation::InstructionEntry { instruction } => flow
                .instruction_facts
                .iter()
                .find(|fact| fact.address == *instruction)
                .map(|fact| fact.constants.as_slice())
                .ok_or_else(|| {
                    register_continuation_error(
                        index,
                        "instruction-entry observation has no dataflow facts",
                    )
                })?,
            RegisterContinuationObservationAnnotation::PostDelay { transfer } => flow
                .transfer_facts
                .iter()
                .find(|fact| fact.instruction == *transfer)
                .map(|fact| fact.constants.as_slice())
                .ok_or_else(|| {
                    register_continuation_error(
                        index,
                        "post-delay observation has no dataflow facts",
                    )
                })?,
        };
        let source_register = constants
            .iter()
            .find(|constant| {
                image.execution_address(VirtualAddress::new(constant.value))
                    == Some(annotation.address)
            })
            .map(|constant| constant.register)
            .ok_or_else(|| {
                register_continuation_error(
                    index,
                    "observation does not carry the annotated PROM address exactly",
                )
            })?;
        let transfer_register = match discovered
            .instructions
            .get(&annotation.transfer)
            .map(|instruction| &instruction.flow)
        {
            Some(Flow::IndirectJump { register }) => *register,
            _ => {
                return Err(register_continuation_error(
                    index,
                    "transfer is not a reachable register-indirect jump",
                ));
            }
        };
        if let Some(handoff) = annotation.handoff {
            validate_register_handoff(
                index,
                handoff,
                annotation.transfer,
                source_register,
                transfer_register,
                discovered,
            )?;
        } else if source_register != transfer_register {
            return Err(register_continuation_error(
                index,
                "observed register does not directly supply the transfer target",
            ));
        }
        if !discovered.instructions.contains_key(&annotation.address) {
            return Err(register_continuation_error(
                index,
                "annotated target is not reachable decoded code",
            ));
        }
    }
    Ok(())
}

fn validate_register_handoff(
    index: usize,
    handoff: VirtualAddress,
    transfer: VirtualAddress,
    source_register: Register,
    transfer_register: Register,
    discovered: &discovery::DiscoveryResult,
) -> Result<(), AnalysisError> {
    let write = discovered
        .instructions
        .get(&handoff)
        .and_then(|instruction| instruction.register_write)
        .ok_or_else(|| register_continuation_error(index, "handoff has no register write"))?;
    if write.destination != transfer_register
        || !expression_copies_register(write.expression, source_register)
    {
        return Err(register_continuation_error(
            index,
            "handoff does not copy the observed register into the transfer register",
        ));
    }
    let mut address = handoff;
    while address < transfer {
        let instruction = discovered.instructions.get(&address).ok_or_else(|| {
            register_continuation_error(index, "handoff path contains undiscovered bytes")
        })?;
        if !matches!(instruction.flow, Flow::Sequential) {
            return Err(register_continuation_error(
                index,
                "handoff path contains an intervening control transfer",
            ));
        }
        address = address.wrapping_add(4);
    }
    if address != transfer {
        return Err(register_continuation_error(
            index,
            "handoff does not precede transfer on a word-aligned path",
        ));
    }
    Ok(())
}

fn expression_copies_register(expression: ValueExpression, source: Register) -> bool {
    match expression {
        ValueExpression::Add { left, right }
        | ValueExpression::Or { left, right }
        | ValueExpression::Xor { left, right } => {
            (left == source && right == Register::ZERO)
                || (right == source && left == Register::ZERO)
        }
        ValueExpression::Subtract { left, right } => left == source && right == Register::ZERO,
        ValueExpression::Copy { source: input }
        | ValueExpression::AddImmediate {
            source: input,
            immediate: 0,
        }
        | ValueExpression::OrImmediate {
            source: input,
            immediate: 0,
        }
        | ValueExpression::XorImmediate {
            source: input,
            immediate: 0,
        }
        | ValueExpression::ShiftLeft {
            source: input,
            amount: 0,
        }
        | ValueExpression::ShiftRightLogical {
            source: input,
            amount: 0,
        }
        | ValueExpression::ShiftRightArithmetic {
            source: input,
            amount: 0,
        } => input == source,
        _ => false,
    }
}

fn register_continuation_error(index: usize, reason: impl Into<String>) -> AnalysisError {
    AnalysisError::AnnotationEvidence {
        kind: "register_continuation",
        index,
        reason: reason.into(),
    }
}

fn consume_annotations(annotations: &AnnotationFile, usage: &mut AnnotationUsage) {
    for index in 0..annotations.functions.len() {
        usage.consume("function", index);
    }
    for index in 0..annotations.code_seeds.len() {
        usage.consume("code_seed", index);
    }
    for index in 0..annotations.relocated_code.len() {
        usage.consume("relocated_code", index);
    }
    for index in 0..annotations.register_continuations.len() {
        usage.consume("register_continuation", index);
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
    use super::{
        AnalysisError, ClassificationEvidence, ContentKind, IndirectTransferDisposition, analyze,
    };
    use crate::address::VirtualAddress;
    use crate::annotations::{
        ANNOTATION_SCHEMA_VERSION, AnnotatedDataKind, AnnotationFile, CodeSeedAnnotation,
        CommentAnnotation, DataRangeAnnotation, FunctionAnnotation, LabelAnnotation,
        RegionAnnotation, RegionKind,
    };
    use crate::emitter;
    use crate::image::{IP12_EXECUTION_BASE, IP12_PROM_SIZE, PromImage};
    use crate::vector::{VECTOR_SLOT_COUNT, VECTOR_SLOT_SIZE};

    #[test]
    fn analysis_closes_direct_and_rom_loaded_indirect_reachability() {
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
        assert_eq!(report.audit.image_bytes, IP12_PROM_SIZE);
        assert_eq!(report.audit.mapped_bytes, IP12_PROM_SIZE);
        assert!(report.audit.complete_content_map);
        assert!(report.audit.unknown_bytes > 0);
        assert!(
            report
                .audit
                .indirect_transfers
                .records
                .iter()
                .any(|record| {
                    record.instruction == VirtualAddress::new(0xbfc0_021c)
                        && record.disposition == IndirectTransferDisposition::Resolved
                })
        );
        assert!(
            report
                .audit
                .indirect_transfers
                .records
                .iter()
                .any(|record| {
                    record.instruction == VirtualAddress::new(0xbfc0_0224)
                        && record.disposition == IndirectTransferDisposition::Return
                })
        );
        assert!(report.audit.prom_pointer_words.iter().any(|pointer| {
            pointer.location == VirtualAddress::new(0xbfc0_0310)
                && pointer.target == VirtualAddress::new(0xbfc0_0230)
                && pointer.target_instruction_valid
        }));
    }

    #[test]
    fn strict_annotations_affect_analysis_and_emitted_source() {
        let image = synthetic_image();
        let annotations = AnnotationFile::validate(
            AnnotationFile {
                schema_version: ANNOTATION_SCHEMA_VERSION,
                image_sha256: image.raw_sha256().to_owned(),
                functions: vec![FunctionAnnotation {
                    address: VirtualAddress::new(0xbfc0_0200),
                    name: Some("reset_entry".to_owned()),
                    description: Some("Synthetic reset entry".to_owned()),
                }],
                code_seeds: vec![CodeSeedAnnotation {
                    address: VirtualAddress::new(0xbfc0_0240),
                    pointer: VirtualAddress::new(0xbfc0_0314),
                }],
                relocated_code: Vec::new(),
                register_continuations: Vec::new(),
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
                    kind: RegionKind::Executable,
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
        assert!(
            report
                .instructions
                .iter()
                .any(|instruction| instruction.address == VirtualAddress::new(0xbfc0_0240))
        );
        assert!(
            !report
                .functions
                .iter()
                .any(|function| function.entry == VirtualAddress::new(0xbfc0_0240))
        );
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
            (0x218, 0x8f39_0310),
            (0x21c, 0x0320_f809),
            (0x220, 0x0000_0000),
            (0x224, 0x03e0_0008),
            (0x228, 0x0000_0000),
            (0x230, 0x2402_0001),
            (0x234, 0x03e0_0008),
            (0x238, 0x0000_0000),
            (0x240, 0x03e0_0008),
            (0x244, 0x0000_0000),
        ];
        for (offset, word) in words {
            write_word(&mut canonical, offset, word);
        }
        write_word(&mut canonical, 0x310, 0xbfc0_0230);
        write_word(&mut canonical, 0x314, 0xbfc0_0240);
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
