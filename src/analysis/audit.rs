//! Deterministic coverage and evidence accounting for analysis reports.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    AUDIT_SCHEMA_VERSION, AnalysisAudit, AnnotationCoverage, ClassificationEvidence,
    ClassificationEvidenceCoverage, ClassificationEvidenceKind, ContentCoverage, ContentKind,
    ContentRange, EntryPoint, EntryPointSource, EntryPointSourceCoverage, EntryPointSourceKind,
    FunctionPointerTable, FunctionPointerTableCoverage, IndirectTarget, IndirectTransferCoverage,
    IndirectTransferDisposition, IndirectTransferEvidence, IndirectTransferRecord,
    InstructionFacts, JumpTable, JumpTableCoverage, MemoryReference, PromAddressStore,
    PromConstantObservation, PromPointerWord, TransferFacts, UnknownRangeProfile,
    UnknownStringCandidate,
};
use crate::address::VirtualAddress;
use crate::annotations::{AnnotationFile, RelocationExecutionAnnotation};
use crate::image::{IP12_EXECUTION_BASE, IP12_PROM_SIZE, PromImage};
use crate::mips::{
    DecodedInstruction, Flow, InstructionClass, MemoryAccessKind, MemoryWidth, Register,
    ValueExpression, decode,
};

#[derive(Clone, Copy)]
pub(super) struct AuditInput<'a> {
    pub(super) image: &'a PromImage,
    pub(super) content: &'a [ContentRange],
    pub(super) entry_points: &'a [EntryPoint],
    pub(super) instructions: &'a [DecodedInstruction],
    pub(super) instruction_facts: &'a [InstructionFacts],
    pub(super) transfer_facts: &'a [TransferFacts],
    pub(super) indirect_targets: &'a [IndirectTarget],
    pub(super) jump_tables: &'a [JumpTable],
    pub(super) function_pointer_tables: &'a [FunctionPointerTable],
    pub(super) raw_indirect_targets: &'a BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>>,
    pub(super) memory_references: &'a [MemoryReference],
    pub(super) annotations: &'a AnnotationFile,
}

pub(super) fn build(input: AuditInput<'_>) -> AnalysisAudit {
    let content_coverage = content_coverage(input.content);
    let mapped_bytes: usize = content_coverage.iter().map(|row| row.bytes).sum();
    let unknown_bytes = content_coverage
        .iter()
        .find(|row| row.kind == ContentKind::Unknown)
        .map_or(0, |row| row.bytes);
    let classified_bytes = mapped_bytes.saturating_sub(unknown_bytes);
    AnalysisAudit {
        schema_version: AUDIT_SCHEMA_VERSION,
        image_bytes: IP12_PROM_SIZE,
        mapped_bytes,
        classified_bytes,
        unknown_bytes,
        complete_content_map: mapped_bytes == IP12_PROM_SIZE,
        fully_classified: unknown_bytes == 0,
        content: content_coverage,
        classification_evidence: classification_evidence_coverage(input.content),
        entry_point_sources: entry_point_source_coverage(input.entry_points),
        indirect_transfers: indirect_transfer_coverage(input),
        jump_tables: jump_table_coverage(input.jump_tables),
        function_pointer_tables: function_pointer_table_coverage(input.function_pointer_tables),
        annotations: AnnotationCoverage {
            functions: input.annotations.functions.len(),
            code_seeds: input.annotations.code_seeds.len(),
            relocated_code: input.annotations.relocated_code.len(),
            register_continuations: input.annotations.register_continuations.len(),
            labels: input.annotations.labels.len(),
            comments: input.annotations.comments.len(),
            data_ranges: input.annotations.data_ranges.len(),
            regions: input.annotations.regions.len(),
        },
        prom_address_stores: prom_address_stores(
            input.image,
            input.instructions,
            input.instruction_facts,
            input.memory_references,
        ),
        prom_pointer_words: prom_pointer_words(input.image, input.content),
        unknown_ranges: unknown_range_profiles(input.image, input.content, input.instruction_facts),
    }
}

fn function_pointer_table_coverage(
    tables: &[FunctionPointerTable],
) -> FunctionPointerTableCoverage {
    let unique_targets: BTreeSet<_> = tables
        .iter()
        .flat_map(|table| table.targets.iter().copied())
        .collect();
    let entries = tables.iter().map(|table| table.entries.len()).sum();
    FunctionPointerTableCoverage {
        tables: tables.len(),
        entries,
        unique_targets: unique_targets.len(),
        bytes: entries * 4,
    }
}

fn jump_table_coverage(jump_tables: &[JumpTable]) -> JumpTableCoverage {
    let unique_targets: BTreeSet<_> = jump_tables
        .iter()
        .flat_map(|table| table.targets.iter().copied())
        .collect();
    let entries = jump_tables.iter().map(|table| table.entries.len()).sum();
    JumpTableCoverage {
        tables: jump_tables.len(),
        entries,
        unique_targets: unique_targets.len(),
        bytes: entries * 4,
    }
}

fn prom_pointer_words(image: &PromImage, content: &[ContentRange]) -> Vec<PromPointerWord> {
    let (words, remainder) = image.canonical().bytes().as_chunks::<4>();
    debug_assert!(remainder.is_empty());
    words
        .iter()
        .enumerate()
        .filter_map(|(index, bytes)| {
            let value = u32::from_be_bytes(*bytes);
            let target = image.execution_address(crate::address::VirtualAddress::new(value))?;
            let location = IP12_EXECUTION_BASE.wrapping_add(
                u32::try_from(index.checked_mul(4)?).expect("PROM word offset fits in u32"),
            );
            let decoded = target_word(image, target).map(|word| decode(target, word));
            let target_instruction_valid =
                decoded.as_ref().is_some_and(DecodedInstruction::is_valid);
            Some(PromPointerWord {
                location,
                value,
                target,
                source_kind: content_kind_at(content, location),
                target_kind: content_kind_at(content, target),
                target_word: decoded.as_ref().map(|instruction| instruction.word),
                target_instruction_valid,
                target_mnemonic: decoded
                    .filter(DecodedInstruction::is_valid)
                    .map(|instruction| instruction.mnemonic),
            })
        })
        .collect()
}

fn target_word(image: &PromImage, target: crate::address::VirtualAddress) -> Option<u32> {
    if !target.is_word_aligned() {
        return None;
    }
    let location = image.resolve_in(crate::image::IP12_EXECUTION_REGION, target)?;
    image.canonical().read_word(location.image_offset).ok()
}

fn content_kind_at(
    content: &[ContentRange],
    address: crate::address::VirtualAddress,
) -> ContentKind {
    content
        .iter()
        .find(|range| address >= range.start && address < range.end)
        .map_or(ContentKind::Unknown, |range| range.kind)
}

fn content_coverage(content: &[ContentRange]) -> Vec<ContentCoverage> {
    const KINDS: [ContentKind; 6] = [
        ContentKind::Instruction,
        ContentKind::Data,
        ContentKind::OpaqueData,
        ContentKind::String,
        ContentKind::Padding,
        ContentKind::Unknown,
    ];
    KINDS
        .into_iter()
        .map(|kind| ContentCoverage {
            kind,
            bytes: content
                .iter()
                .filter(|range| range.kind == kind)
                .map(range_length)
                .sum(),
            ranges: content.iter().filter(|range| range.kind == kind).count(),
        })
        .collect()
}

fn classification_evidence_coverage(
    content: &[ContentRange],
) -> Vec<ClassificationEvidenceCoverage> {
    const KINDS: [ClassificationEvidenceKind; 18] = [
        ClassificationEvidenceKind::FirmwareVector,
        ClassificationEvidenceKind::ReachableCode,
        ClassificationEvidenceKind::DeadFallthroughCode,
        ClassificationEvidenceKind::RelocatedCode,
        ClassificationEvidenceKind::Annotation,
        ClassificationEvidenceKind::MemoryReference,
        ClassificationEvidenceKind::PromPointer,
        ClassificationEvidenceKind::PointerTableSeparator,
        ClassificationEvidenceKind::JumpTable,
        ClassificationEvidenceKind::FunctionPointerTable,
        ClassificationEvidenceKind::ConstantAddress,
        ClassificationEvidenceKind::PostDelayConstantAddress,
        ClassificationEvidenceKind::StringHeuristic,
        ClassificationEvidenceKind::StringPoolNeighbor,
        ClassificationEvidenceKind::NonExecutableRegion,
        ClassificationEvidenceKind::FillPattern,
        ClassificationEvidenceKind::CodeAlignment,
        ClassificationEvidenceKind::StringAlignment,
    ];
    let mut totals: BTreeMap<ClassificationEvidenceKind, (usize, usize)> = BTreeMap::new();
    for range in content {
        let kinds: BTreeSet<_> = range.evidence.iter().map(evidence_kind).collect();
        for kind in kinds {
            let entry = totals.entry(kind).or_default();
            entry.0 += range_length(range);
            entry.1 += 1;
        }
    }
    KINDS
        .into_iter()
        .map(|kind| {
            let (bytes, ranges) = totals.get(&kind).copied().unwrap_or_default();
            ClassificationEvidenceCoverage {
                kind,
                bytes,
                ranges,
            }
        })
        .collect()
}

fn evidence_kind(evidence: &ClassificationEvidence) -> ClassificationEvidenceKind {
    match evidence {
        ClassificationEvidence::FirmwareVector => ClassificationEvidenceKind::FirmwareVector,
        ClassificationEvidence::ReachableCode => ClassificationEvidenceKind::ReachableCode,
        ClassificationEvidence::DeadFallthroughCode { .. } => {
            ClassificationEvidenceKind::DeadFallthroughCode
        }
        ClassificationEvidence::RelocatedCode { .. } => ClassificationEvidenceKind::RelocatedCode,
        ClassificationEvidence::Annotation { .. } => ClassificationEvidenceKind::Annotation,
        ClassificationEvidence::MemoryReference { .. } => {
            ClassificationEvidenceKind::MemoryReference
        }
        ClassificationEvidence::PromPointer { .. } => ClassificationEvidenceKind::PromPointer,
        ClassificationEvidence::PointerTableSeparator { .. } => {
            ClassificationEvidenceKind::PointerTableSeparator
        }
        ClassificationEvidence::JumpTable { .. } => ClassificationEvidenceKind::JumpTable,
        ClassificationEvidence::FunctionPointerTable { .. } => {
            ClassificationEvidenceKind::FunctionPointerTable
        }
        ClassificationEvidence::ConstantAddress { .. } => {
            ClassificationEvidenceKind::ConstantAddress
        }
        ClassificationEvidence::PostDelayConstantAddress { .. } => {
            ClassificationEvidenceKind::PostDelayConstantAddress
        }
        ClassificationEvidence::StringHeuristic => ClassificationEvidenceKind::StringHeuristic,
        ClassificationEvidence::StringPoolNeighbor { .. } => {
            ClassificationEvidenceKind::StringPoolNeighbor
        }
        ClassificationEvidence::NonExecutableRegion { .. } => {
            ClassificationEvidenceKind::NonExecutableRegion
        }
        ClassificationEvidence::FillPattern { .. } => ClassificationEvidenceKind::FillPattern,
        ClassificationEvidence::CodeAlignment { .. } => ClassificationEvidenceKind::CodeAlignment,
        ClassificationEvidence::StringAlignment { .. } => {
            ClassificationEvidenceKind::StringAlignment
        }
    }
}

fn entry_point_source_coverage(entry_points: &[EntryPoint]) -> Vec<EntryPointSourceCoverage> {
    const KINDS: [EntryPointSourceKind; 6] = [
        EntryPointSourceKind::ResetVector,
        EntryPointSourceKind::FirmwareVector,
        EntryPointSourceKind::DirectCall,
        EntryPointSourceKind::IndirectCall,
        EntryPointSourceKind::BranchAndLink,
        EntryPointSourceKind::Annotation,
    ];
    let mut totals: BTreeMap<EntryPointSourceKind, (usize, usize)> = BTreeMap::new();
    for entry_point in entry_points {
        let mut represented = BTreeSet::new();
        for source in &entry_point.sources {
            let kind = entry_point_source_kind(source);
            totals.entry(kind).or_default().1 += 1;
            represented.insert(kind);
        }
        for kind in represented {
            totals.entry(kind).or_default().0 += 1;
        }
    }
    KINDS
        .into_iter()
        .map(|kind| {
            let (entry_points, evidence_records) = totals.get(&kind).copied().unwrap_or_default();
            EntryPointSourceCoverage {
                kind,
                entry_points,
                evidence_records,
            }
        })
        .collect()
}

fn entry_point_source_kind(source: &EntryPointSource) -> EntryPointSourceKind {
    match source {
        EntryPointSource::ResetVector => EntryPointSourceKind::ResetVector,
        EntryPointSource::FirmwareVector { .. } => EntryPointSourceKind::FirmwareVector,
        EntryPointSource::DirectCall { .. } => EntryPointSourceKind::DirectCall,
        EntryPointSource::IndirectCall { .. } => EntryPointSourceKind::IndirectCall,
        EntryPointSource::BranchAndLink { .. } => EntryPointSourceKind::BranchAndLink,
        EntryPointSource::Annotation { .. } => EntryPointSourceKind::Annotation,
    }
}

fn indirect_transfer_coverage(input: AuditInput<'_>) -> IndirectTransferCoverage {
    let AuditInput {
        image,
        instructions,
        instruction_facts,
        transfer_facts,
        indirect_targets,
        jump_tables,
        function_pointer_tables,
        raw_indirect_targets,
        memory_references,
        annotations,
        ..
    } = input;
    let targets: BTreeMap<_, _> = indirect_targets
        .iter()
        .map(|target| (target.instruction, target.targets.clone()))
        .collect();
    let facts: BTreeMap<_, _> = instruction_facts
        .iter()
        .map(|fact| (fact.address, fact))
        .collect();
    let post_delay_facts: BTreeMap<_, _> = transfer_facts
        .iter()
        .map(|fact| (fact.instruction, fact))
        .collect();
    let classification = IndirectClassificationContext::new(
        image,
        instructions,
        annotations,
        jump_tables,
        function_pointer_tables,
        memory_references,
    );
    let mut records = Vec::new();
    for instruction in instructions {
        let (target_register, unresolved) = match instruction.flow {
            Flow::IndirectJump { register } => {
                let disposition = if register == Register::RA {
                    IndirectTransferDisposition::Return
                } else {
                    IndirectTransferDisposition::UnresolvedJump
                };
                (register, disposition)
            }
            Flow::IndirectCall { register, .. } => {
                (register, IndirectTransferDisposition::UnresolvedCall)
            }
            Flow::Sequential
            | Flow::Conditional { .. }
            | Flow::DirectJump { .. }
            | Flow::DirectCall { .. }
            | Flow::Exception => continue,
        };
        let resolved = targets
            .get(&instruction.address)
            .cloned()
            .unwrap_or_default();
        let raw_targets = raw_indirect_targets
            .get(&instruction.address)
            .map_or_else(Vec::new, |targets| targets.iter().copied().collect());
        let rejected_non_executable_targets = raw_targets
            .iter()
            .filter_map(|target| image.execution_address(*target))
            .filter(|target| annotations.non_executable_region(*target).is_some())
            .collect();
        let classified = classification.classify(instruction, unresolved, &resolved, &raw_targets);
        records.push(IndirectTransferRecord {
            instruction: instruction.address,
            target_register,
            target_register_name: target_register.name().to_owned(),
            disposition: classified.disposition,
            evidence: classified.evidence,
            targets: resolved,
            raw_targets,
            rejected_non_executable_targets,
            live_prom_constants: facts
                .get(&instruction.address)
                .map_or_else(Vec::new, |fact| prom_constant_observations(image, fact)),
            post_delay_prom_constants: post_delay_facts
                .get(&instruction.address)
                .map_or_else(Vec::new, |fact| {
                    prom_constant_observations_from(image, fact.instruction, &fact.constants)
                }),
        });
    }
    summarize_indirect_transfers(records)
}

fn summarize_indirect_transfers(records: Vec<IndirectTransferRecord>) -> IndirectTransferCoverage {
    let resolved = count_disposition(&records, IndirectTransferDisposition::Resolved);
    let relocated_code = count_disposition(&records, IndirectTransferDisposition::RelocatedCode);
    let external = count_disposition(&records, IndirectTransferDisposition::External);
    let returns = count_disposition(&records, IndirectTransferDisposition::Return);
    let saved_continuations =
        count_disposition(&records, IndirectTransferDisposition::SavedContinuation);
    let exception_returns =
        count_disposition(&records, IndirectTransferDisposition::ExceptionReturn);
    let dynamic_calls = count_disposition(&records, IndirectTransferDisposition::DynamicCall);
    let unresolved_jumps = count_disposition(&records, IndirectTransferDisposition::UnresolvedJump);
    let unresolved_calls = count_disposition(&records, IndirectTransferDisposition::UnresolvedCall);
    IndirectTransferCoverage {
        total: records.len(),
        resolved,
        relocated_code,
        external,
        returns,
        saved_continuations,
        exception_returns,
        dynamic_calls,
        unresolved_jumps,
        unresolved_calls,
        records,
    }
}

struct TransferClassification {
    disposition: IndirectTransferDisposition,
    evidence: Vec<IndirectTransferEvidence>,
}

struct IndirectClassificationContext<'a> {
    image: &'a PromImage,
    instructions: BTreeMap<VirtualAddress, &'a DecodedInstruction>,
    annotations: &'a AnnotationFile,
    jump_tables: BTreeMap<VirtualAddress, &'a JumpTable>,
    function_pointer_tables: BTreeMap<VirtualAddress, &'a FunctionPointerTable>,
    memory_sources: BTreeMap<VirtualAddress, Vec<VirtualAddress>>,
}

impl<'a> IndirectClassificationContext<'a> {
    fn new(
        image: &'a PromImage,
        instructions: &'a [DecodedInstruction],
        annotations: &'a AnnotationFile,
        jump_tables: &'a [JumpTable],
        function_pointer_tables: &'a [FunctionPointerTable],
        memory_references: &'a [MemoryReference],
    ) -> Self {
        let mut memory_sources: BTreeMap<VirtualAddress, Vec<VirtualAddress>> = BTreeMap::new();
        for reference in memory_references {
            memory_sources
                .entry(reference.instruction)
                .or_default()
                .push(reference.target_virtual);
        }
        for sources in memory_sources.values_mut() {
            sources.sort_unstable();
            sources.dedup();
        }
        Self {
            image,
            instructions: instructions
                .iter()
                .map(|instruction| (instruction.address, instruction))
                .collect(),
            annotations,
            jump_tables: jump_tables
                .iter()
                .map(|table| (table.dispatch, table))
                .collect(),
            function_pointer_tables: function_pointer_tables
                .iter()
                .map(|table| (table.dispatch, table))
                .collect(),
            memory_sources,
        }
    }

    fn classify(
        &self,
        instruction: &DecodedInstruction,
        unresolved: IndirectTransferDisposition,
        resolved: &[VirtualAddress],
        raw_targets: &[VirtualAddress],
    ) -> TransferClassification {
        if unresolved == IndirectTransferDisposition::Return {
            return TransferClassification {
                disposition: IndirectTransferDisposition::Return,
                evidence: vec![IndirectTransferEvidence::ArchitecturalReturn],
            };
        }
        if !resolved.is_empty() {
            return TransferClassification {
                disposition: IndirectTransferDisposition::Resolved,
                evidence: self.resolved_evidence(instruction.address, raw_targets),
            };
        }
        if let Some(evidence) = self.relocated_code_evidence(instruction.address) {
            return TransferClassification {
                disposition: IndirectTransferDisposition::RelocatedCode,
                evidence: vec![evidence],
            };
        }
        if unresolved == IndirectTransferDisposition::UnresolvedJump {
            if let Some(evidence) = self.exception_return_evidence(instruction) {
                return TransferClassification {
                    disposition: IndirectTransferDisposition::ExceptionReturn,
                    evidence: vec![evidence],
                };
            }
            if let Some(evidence) = self.saved_return_evidence(instruction) {
                return TransferClassification {
                    disposition: IndirectTransferDisposition::Return,
                    evidence: vec![evidence],
                };
            }
            if let Some(evidence) = self.saved_continuation_evidence(instruction) {
                return TransferClassification {
                    disposition: IndirectTransferDisposition::SavedContinuation,
                    evidence: vec![evidence],
                };
            }
        }
        if !raw_targets.is_empty()
            && raw_targets
                .iter()
                .all(|target| self.image.execution_address(*target).is_none())
        {
            return TransferClassification {
                disposition: IndirectTransferDisposition::External,
                evidence: vec![IndirectTransferEvidence::ExternalConstant],
            };
        }
        if unresolved == IndirectTransferDisposition::UnresolvedCall
            && let Some(evidence) = self.dynamic_call_evidence(instruction)
        {
            return TransferClassification {
                disposition: IndirectTransferDisposition::DynamicCall,
                evidence: vec![evidence],
            };
        }
        TransferClassification {
            disposition: unresolved,
            evidence: Vec::new(),
        }
    }

    fn resolved_evidence(
        &self,
        instruction: VirtualAddress,
        raw_targets: &[VirtualAddress],
    ) -> Vec<IndirectTransferEvidence> {
        let mut evidence = Vec::new();
        if !raw_targets.is_empty() {
            evidence.push(IndirectTransferEvidence::ConstantPropagation);
        }
        if let Some(table) = self.jump_tables.get(&instruction) {
            evidence.push(IndirectTransferEvidence::JumpTable {
                start: table.start,
                bound: table.bound,
                guard: table.guard,
            });
        }
        if let Some(table) = self.function_pointer_tables.get(&instruction) {
            evidence.push(IndirectTransferEvidence::FunctionPointerTable {
                start: table.start,
                stride: table.stride,
                entries: table.entries.len(),
            });
        }
        evidence.extend(
            self.annotations
                .register_continuations
                .iter()
                .enumerate()
                .filter(|(_, annotation)| annotation.transfer == instruction)
                .map(
                    |(index, _)| IndirectTransferEvidence::RegisterContinuationAnnotation { index },
                ),
        );
        if evidence.is_empty() {
            evidence.push(IndirectTransferEvidence::ConstantPropagation);
        }
        evidence
    }

    fn relocated_code_evidence(
        &self,
        instruction: VirtualAddress,
    ) -> Option<IndirectTransferEvidence> {
        for (index, annotation) in self.annotations.relocated_code.iter().enumerate() {
            let RelocationExecutionAnnotation::IndirectTransfer {
                transfer,
                continuation,
            } = &annotation.execution
            else {
                continue;
            };
            if *transfer == instruction {
                return Some(IndirectTransferEvidence::RelocatedCodeEntry {
                    index,
                    destination: annotation.destination_start,
                });
            }
            if annotation.source_end.wrapping_add_signed(-8) == instruction {
                return Some(IndirectTransferEvidence::RelocatedCodeTerminal {
                    index,
                    continuation: *continuation,
                });
            }
        }
        None
    }

    fn saved_return_evidence(
        &self,
        instruction: &DecodedInstruction,
    ) -> Option<IndirectTransferEvidence> {
        let target = indirect_jump_register(instruction)?;
        for distance in 1_u32..=128 {
            let address = instruction
                .address
                .wrapping_add_signed(-i32::try_from(distance * 4).ok()?);
            let candidate = self.instructions.get(&address)?;
            let Some(write) = candidate
                .register_write
                .filter(|write| write.destination == target)
            else {
                continue;
            };
            if !expression_copies_register(write.expression, Register::RA)
                || !self
                    .instructions
                    .range(address..instruction.address)
                    .any(|(_, nested)| nested.flow.is_call())
            {
                return None;
            }
            return Some(IndirectTransferEvidence::SavedReturnAddress { save: address });
        }
        None
    }

    fn saved_continuation_evidence(
        &self,
        instruction: &DecodedInstruction,
    ) -> Option<IndirectTransferEvidence> {
        let target = indirect_jump_register(instruction)?;
        let guard_address = instruction.address.wrapping_add_signed(-16);
        let guard_delay = instruction.address.wrapping_add_signed(-12);
        let handoff_address = instruction.address.wrapping_add_signed(-8);
        let gap = instruction.address.wrapping_add_signed(-4);
        let clear_address = instruction.address.wrapping_add(4);
        let guard = self.instructions.get(&guard_address)?;
        let handoff = self.instructions.get(&handoff_address)?;
        let source = copied_register(
            handoff
                .register_write
                .filter(|write| write.destination == target)?
                .expression,
        )?;
        if matches!(source, Register::ZERO | Register::RA)
            || !is_zero_guard(guard, source, instruction.address.wrapping_add(8))
            || self.instructions.get(&guard_delay)?.word != 0
            || self.instructions.get(&gap)?.word != 0
            || !self
                .instructions
                .get(&clear_address)?
                .register_write
                .is_some_and(|write| {
                    write.destination == source && expression_is_zero(write.expression)
                })
        {
            return None;
        }
        Some(IndirectTransferEvidence::SavedContinuation {
            guard: guard_address,
            handoff: handoff_address,
            source_register: source,
            clear: clear_address,
        })
    }

    fn exception_return_evidence(
        &self,
        instruction: &DecodedInstruction,
    ) -> Option<IndirectTransferEvidence> {
        let target = indirect_jump_register(instruction)?;
        let rfe = instruction.address.wrapping_add(4);
        let delay = self.instructions.get(&rfe)?;
        if delay.word != 0x4200_0010 || delay.mnemonic != "rfe" {
            return None;
        }
        for distance in 1_u32..=8 {
            let restore = instruction
                .address
                .wrapping_add_signed(-i32::try_from(distance * 4).ok()?);
            let candidate = self.instructions.get(&restore)?;
            let Some(write) = candidate
                .register_write
                .filter(|write| write.destination == target)
            else {
                continue;
            };
            let memory = candidate.memory?;
            if memory.kind != MemoryAccessKind::Load
                || memory.width != MemoryWidth::Word
                || memory.data_register != Some(target)
                || !matches!(write.expression, ValueExpression::Unknown)
            {
                return None;
            }
            return Some(IndirectTransferEvidence::ExceptionReturn { restore, rfe });
        }
        None
    }

    fn dynamic_call_evidence(
        &self,
        instruction: &DecodedInstruction,
    ) -> Option<IndirectTransferEvidence> {
        let Flow::IndirectCall {
            register: target, ..
        } = instruction.flow
        else {
            return None;
        };
        for distance in 1_u32..=6 {
            let load_address = instruction
                .address
                .wrapping_add_signed(-i32::try_from(distance * 4).ok()?);
            let candidate = self.instructions.get(&load_address)?;
            let Some(write) = candidate
                .register_write
                .filter(|write| write.destination == target)
            else {
                if !matches!(
                    candidate.flow,
                    Flow::Sequential | Flow::Conditional { link: false, .. }
                ) {
                    return None;
                }
                continue;
            };
            let memory = candidate.memory?;
            let source_addresses = self
                .memory_sources
                .get(&load_address)
                .cloned()
                .unwrap_or_default();
            if memory.kind != MemoryAccessKind::Load
                || memory.width != MemoryWidth::Word
                || memory.data_register != Some(target)
                || !matches!(write.expression, ValueExpression::Unknown)
                || source_addresses
                    .iter()
                    .any(|source| self.image.execution_address(*source).is_some())
            {
                return None;
            }
            return Some(IndirectTransferEvidence::DynamicFunctionPointerLoad {
                load: load_address,
                base_register: memory.base,
                displacement: memory.displacement,
                source_addresses,
            });
        }
        None
    }
}

fn indirect_jump_register(instruction: &DecodedInstruction) -> Option<Register> {
    match instruction.flow {
        Flow::IndirectJump { register } => Some(register),
        _ => None,
    }
}

fn copied_register(expression: ValueExpression) -> Option<Register> {
    match expression {
        ValueExpression::Copy { source }
        | ValueExpression::AddImmediate {
            source,
            immediate: 0,
        }
        | ValueExpression::OrImmediate {
            source,
            immediate: 0,
        }
        | ValueExpression::XorImmediate {
            source,
            immediate: 0,
        } => Some(source),
        ValueExpression::Add { left, right }
        | ValueExpression::Or { left, right }
        | ValueExpression::Xor { left, right } => match (left, right) {
            (source, Register::ZERO) | (Register::ZERO, source) => Some(source),
            _ => None,
        },
        ValueExpression::Subtract {
            left,
            right: Register::ZERO,
        }
        | ValueExpression::ShiftLeft {
            source: left,
            amount: 0,
        }
        | ValueExpression::ShiftRightLogical {
            source: left,
            amount: 0,
        }
        | ValueExpression::ShiftRightArithmetic {
            source: left,
            amount: 0,
        } => Some(left),
        _ => None,
    }
}

fn expression_copies_register(expression: ValueExpression, source: Register) -> bool {
    copied_register(expression) == Some(source)
}

fn expression_is_zero(expression: ValueExpression) -> bool {
    matches!(expression, ValueExpression::Constant { value: 0 })
        || copied_register(expression) == Some(Register::ZERO)
}

fn is_zero_guard(
    instruction: &DecodedInstruction,
    register: Register,
    expected_target: VirtualAddress,
) -> bool {
    if !matches!(
        instruction.flow,
        Flow::Conditional {
            target,
            link: false,
        } if target == expected_target
    ) || instruction.word >> 26 != 4
    {
        return false;
    }
    let first = usize::try_from((instruction.word >> 21) & 0x1f).expect("register field fits");
    let second = usize::try_from((instruction.word >> 16) & 0x1f).expect("register field fits");
    (first == register.index() && second == Register::ZERO.index())
        || (first == Register::ZERO.index() && second == register.index())
}

fn unknown_range_profiles(
    image: &PromImage,
    content: &[ContentRange],
    instruction_facts: &[InstructionFacts],
) -> Vec<UnknownRangeProfile> {
    let observations: Vec<_> = instruction_facts
        .iter()
        .flat_map(|fact| prom_constant_observations(image, fact))
        .collect();
    content
        .iter()
        .filter(|range| range.kind == ContentKind::Unknown)
        .map(|range| unknown_range_profile(image, range, &observations))
        .collect()
}

fn prom_address_stores(
    image: &PromImage,
    instructions: &[DecodedInstruction],
    instruction_facts: &[InstructionFacts],
    memory_references: &[MemoryReference],
) -> Vec<PromAddressStore> {
    let facts: BTreeMap<_, _> = instruction_facts
        .iter()
        .map(|fact| (fact.address, fact))
        .collect();
    let mut output = Vec::new();
    for instruction in instructions {
        let Some(memory) = instruction.memory else {
            continue;
        };
        if memory.kind != crate::mips::MemoryAccessKind::Store {
            continue;
        }
        let Some(source_register) = memory.data_register else {
            continue;
        };
        let Some(constant) = facts.get(&instruction.address).and_then(|fact| {
            fact.constants
                .iter()
                .find(|constant| constant.register == source_register)
        }) else {
            continue;
        };
        let Some(target) =
            image.execution_address(crate::address::VirtualAddress::new(constant.value))
        else {
            continue;
        };
        let mut destinations: Vec<_> = memory_references
            .iter()
            .filter(|reference| reference.instruction == instruction.address)
            .map(|reference| reference.target_virtual)
            .collect();
        destinations.sort_unstable();
        destinations.dedup();
        output.push(PromAddressStore {
            instruction: instruction.address,
            source_register,
            source_register_name: source_register.name().to_owned(),
            value: constant.value,
            target,
            destinations,
        });
    }
    output
}

fn unknown_range_profile(
    image: &PromImage,
    range: &ContentRange,
    observations: &[PromConstantObservation],
) -> UnknownRangeProfile {
    let canonical = image.canonical().bytes();
    let start_offset = usize::try_from(range.start.value() - IP12_EXECUTION_BASE.value())
        .expect("IP12 PROM range offset fits in usize");
    let end_offset = usize::try_from(range.end.value() - IP12_EXECUTION_BASE.value())
        .expect("IP12 PROM range offset fits in usize");
    let bytes = &canonical[start_offset..end_offset];
    let boundary = unknown_range_boundary(image, range);
    let aligned_start = start_offset.next_multiple_of(4);
    let aligned_end = end_offset - end_offset % 4;
    let mut aligned_words = 0;
    let mut valid_mips_words = 0;
    let mut control_transfer_words = 0;
    let mut return_words = 0;
    let mut stack_frame_words = 0;
    let mut prom_pointer_words = 0;
    for offset in (aligned_start..aligned_end).step_by(4) {
        let word = u32::from_be_bytes(
            canonical[offset..offset + 4]
                .try_into()
                .expect("aligned word has four bytes"),
        );
        let address = IP12_EXECUTION_BASE
            .wrapping_add(u32::try_from(offset).expect("IP12 PROM offset fits in u32"));
        let instruction = decode(address, word);
        aligned_words += 1;
        if instruction.class != InstructionClass::Invalid {
            valid_mips_words += 1;
            if !matches!(instruction.flow, Flow::Sequential) {
                control_transfer_words += 1;
            }
            if matches!(
                instruction.flow,
                Flow::IndirectJump {
                    register: Register::RA
                }
            ) {
                return_words += 1;
            }
            if is_stack_frame_allocation(word) {
                stack_frame_words += 1;
            }
        }
        if image
            .execution_address(crate::address::VirtualAddress::new(word))
            .is_some()
        {
            prom_pointer_words += 1;
        }
    }
    let (zero_bytes, ff_bytes) = bytes.iter().fold((0, 0), |(zeros, ones), byte| {
        (
            zeros + usize::from(*byte == 0),
            ones + usize::from(*byte == 0xff),
        )
    });
    UnknownRangeProfile {
        start: range.start,
        end: range.end,
        bytes: bytes.len(),
        start_word: boundary.start_word,
        start_mnemonic: boundary.start_mnemonic,
        starts_with_stack_frame: boundary.starts_with_stack_frame,
        preceded_by_return: boundary.preceded_by_return,
        preceded_by_unconditional_transfer: boundary.preceded_by_unconditional_transfer,
        aligned_words,
        valid_mips_words,
        control_transfer_words,
        return_words,
        stack_frame_words,
        prom_pointer_words,
        zero_bytes,
        ff_bytes,
        printable_ascii_bytes: bytes.iter().filter(|byte| is_string_byte(**byte)).count(),
        constant_observations: observations
            .iter()
            .filter(|observation| {
                observation.target >= range.start && observation.target < range.end
            })
            .cloned()
            .collect(),
        string_candidates: unknown_string_candidates(range.start, bytes),
    }
}

struct UnknownRangeBoundary {
    start_word: Option<u32>,
    start_mnemonic: Option<String>,
    starts_with_stack_frame: bool,
    preceded_by_return: bool,
    preceded_by_unconditional_transfer: bool,
}

fn unknown_range_boundary(image: &PromImage, range: &ContentRange) -> UnknownRangeBoundary {
    let start_word = range
        .start
        .is_word_aligned()
        .then(|| target_word(image, range.start))
        .flatten();
    let start_instruction = start_word.map(|word| decode(range.start, word));
    let has_preceding_transfer = range.start.value() >= IP12_EXECUTION_BASE.value().wrapping_add(8);
    let preceding_transfer = has_preceding_transfer
        .then(|| target_word(image, range.start.wrapping_add_signed(-8)))
        .flatten()
        .map(|word| decode(range.start.wrapping_add_signed(-8), word));
    UnknownRangeBoundary {
        start_word,
        start_mnemonic: start_instruction
            .filter(DecodedInstruction::is_valid)
            .map(|instruction| instruction.mnemonic),
        starts_with_stack_frame: start_word.is_some_and(is_stack_frame_allocation),
        preceded_by_return: preceding_transfer.as_ref().is_some_and(|instruction| {
            matches!(
                instruction.flow,
                Flow::IndirectJump {
                    register: Register::RA
                }
            )
        }),
        preceded_by_unconditional_transfer: preceding_transfer.is_some_and(|instruction| {
            matches!(
                instruction.flow,
                Flow::DirectJump { .. } | Flow::IndirectJump { .. }
            )
        }),
    }
}

fn prom_constant_observations(
    image: &PromImage,
    fact: &InstructionFacts,
) -> Vec<PromConstantObservation> {
    prom_constant_observations_from(image, fact.address, &fact.constants)
}

fn prom_constant_observations_from(
    image: &PromImage,
    instruction: VirtualAddress,
    constants: &[super::KnownRegisterValue],
) -> Vec<PromConstantObservation> {
    constants
        .iter()
        .filter_map(|constant| {
            let target =
                image.execution_address(crate::address::VirtualAddress::new(constant.value))?;
            Some(PromConstantObservation {
                instruction,
                register: constant.register,
                value: constant.value,
                target,
            })
        })
        .collect()
}

fn unknown_string_candidates(
    start: crate::address::VirtualAddress,
    bytes: &[u8],
) -> Vec<UnknownStringCandidate> {
    let mut candidates = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let mut end = index;
        while end < bytes.len() && is_string_byte(bytes[end]) {
            end += 1;
        }
        if end - index >= 4 && end < bytes.len() && bytes[end] == 0 {
            candidates.push(UnknownStringCandidate {
                address: start.wrapping_add(
                    u32::try_from(index).expect("IP12 PROM string offset fits in u32"),
                ),
                length: end - index,
                value: String::from_utf8_lossy(&bytes[index..end]).into_owned(),
            });
            index = end + 1;
        } else {
            index = if end == index { index + 1 } else { end };
        }
    }
    candidates
}

fn is_string_byte(byte: u8) -> bool {
    byte.is_ascii_graphic() || matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

fn is_stack_frame_allocation(word: u32) -> bool {
    let opcode = word >> 26;
    let source = (word >> 21) & 0x1f;
    let target = (word >> 16) & 0x1f;
    let immediate = word & 0xffff;
    opcode == 9 && source == 29 && target == 29 && immediate & 0x8000 != 0
}

fn count_disposition(
    records: &[IndirectTransferRecord],
    disposition: IndirectTransferDisposition,
) -> usize {
    records
        .iter()
        .filter(|record| record.disposition == disposition)
        .count()
}

fn range_length(range: &ContentRange) -> usize {
    usize::try_from(range.end.value() - range.start.value())
        .expect("IP12 PROM content range length fits in usize")
}

#[cfg(test)]
mod tests {
    use super::{AuditInput, build};
    use crate::address::VirtualAddress;
    use crate::analysis::{ContentKind, IndirectTransferDisposition, IndirectTransferEvidence};
    use crate::annotations::AnnotationFile;
    use crate::image::{IP12_PROM_SIZE, PromImage};
    use crate::mips::decode;

    #[test]
    fn disposition_counts_match_records() {
        let image = PromImage::from_bytes(vec![0; IP12_PROM_SIZE]).unwrap();
        let annotations = AnnotationFile::empty(&image);
        let audit = build(AuditInput {
            image: &image,
            content: &[],
            entry_points: &[],
            instructions: &[],
            instruction_facts: &[],
            transfer_facts: &[],
            indirect_targets: &[],
            jump_tables: &[],
            function_pointer_tables: &[],
            raw_indirect_targets: &std::collections::BTreeMap::new(),
            memory_references: &[],
            annotations: &annotations,
        });
        assert_eq!(audit.mapped_bytes, 0);
        assert_eq!(audit.unknown_bytes, 0);
        assert_eq!(audit.indirect_transfers.total, 0);
        assert!(
            audit
                .content
                .iter()
                .any(|row| row.kind == ContentKind::Unknown && row.bytes == 0)
        );
        assert!(
            audit.indirect_transfers.records.iter().all(|record| {
                record.disposition != IndirectTransferDisposition::UnresolvedCall
            })
        );
    }

    #[test]
    fn classifies_a_call_target_loaded_from_a_runtime_object() {
        let image = PromImage::from_bytes(vec![0; IP12_PROM_SIZE]).unwrap();
        let annotations = AnnotationFile::empty(&image);
        let instructions = [
            decode(VirtualAddress::new(0xbfc0_0200), 0x8c59_000c),
            decode(VirtualAddress::new(0xbfc0_0204), 0),
            decode(VirtualAddress::new(0xbfc0_0208), 0x0320_f809),
            decode(VirtualAddress::new(0xbfc0_020c), 0),
        ];
        let audit = build(AuditInput {
            image: &image,
            content: &[],
            entry_points: &[],
            instructions: &instructions,
            instruction_facts: &[],
            transfer_facts: &[],
            indirect_targets: &[],
            jump_tables: &[],
            function_pointer_tables: &[],
            raw_indirect_targets: &std::collections::BTreeMap::new(),
            memory_references: &[],
            annotations: &annotations,
        });
        let record = &audit.indirect_transfers.records[0];
        assert_eq!(record.disposition, IndirectTransferDisposition::DynamicCall);
        assert_eq!(
            record.evidence,
            [IndirectTransferEvidence::DynamicFunctionPointerLoad {
                load: VirtualAddress::new(0xbfc0_0200),
                base_register: crate::mips::Register::V0,
                displacement: 12,
                source_addresses: Vec::new(),
            }]
        );
    }

    #[test]
    fn classifies_a_guarded_runtime_call_target() {
        let image = PromImage::from_bytes(vec![0; IP12_PROM_SIZE]).unwrap();
        let annotations = AnnotationFile::empty(&image);
        let instructions = [
            decode(VirtualAddress::new(0xbfc0_0200), 0x8c59_000c),
            decode(VirtualAddress::new(0xbfc0_0204), 0x1040_0002),
            decode(VirtualAddress::new(0xbfc0_0208), 0),
            decode(VirtualAddress::new(0xbfc0_020c), 0x0060_e821),
            decode(VirtualAddress::new(0xbfc0_0210), 0x0320_f809),
            decode(VirtualAddress::new(0xbfc0_0214), 0),
        ];
        let audit = build(AuditInput {
            image: &image,
            content: &[],
            entry_points: &[],
            instructions: &instructions,
            instruction_facts: &[],
            transfer_facts: &[],
            indirect_targets: &[],
            jump_tables: &[],
            function_pointer_tables: &[],
            raw_indirect_targets: &std::collections::BTreeMap::new(),
            memory_references: &[],
            annotations: &annotations,
        });
        let record = &audit.indirect_transfers.records[0];
        assert_eq!(record.disposition, IndirectTransferDisposition::DynamicCall);
        assert_eq!(
            record.evidence,
            [IndirectTransferEvidence::DynamicFunctionPointerLoad {
                load: VirtualAddress::new(0xbfc0_0200),
                base_register: crate::mips::Register::V0,
                displacement: 12,
                source_addresses: Vec::new(),
            }]
        );
    }

    #[test]
    fn classifies_a_runtime_call_target_guarded_by_a_skip_branch() {
        let image = PromImage::from_bytes(vec![0; IP12_PROM_SIZE]).unwrap();
        let annotations = AnnotationFile::empty(&image);
        let instructions = [
            decode(VirtualAddress::new(0xbfc0_0300), 0x8c62_000c),
            decode(VirtualAddress::new(0xbfc0_0304), 0),
            decode(VirtualAddress::new(0xbfc0_0308), 0x1040_0004),
            decode(VirtualAddress::new(0xbfc0_030c), 0),
            decode(VirtualAddress::new(0xbfc0_0310), 0x0040_f809),
            decode(VirtualAddress::new(0xbfc0_0314), 0),
        ];
        let audit = build(AuditInput {
            image: &image,
            content: &[],
            entry_points: &[],
            instructions: &instructions,
            instruction_facts: &[],
            transfer_facts: &[],
            indirect_targets: &[],
            jump_tables: &[],
            function_pointer_tables: &[],
            raw_indirect_targets: &std::collections::BTreeMap::new(),
            memory_references: &[],
            annotations: &annotations,
        });
        let record = &audit.indirect_transfers.records[0];
        assert_eq!(record.disposition, IndirectTransferDisposition::DynamicCall);
        assert_eq!(
            record.evidence,
            [IndirectTransferEvidence::DynamicFunctionPointerLoad {
                load: VirtualAddress::new(0xbfc0_0300),
                base_register: crate::mips::Register::V1,
                displacement: 12,
                source_addresses: Vec::new(),
            }]
        );
    }
}
