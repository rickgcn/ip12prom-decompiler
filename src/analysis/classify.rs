use std::collections::{BTreeMap, BTreeSet};

use crate::address::{ImageOffset, VirtualAddress};
use crate::analysis::dataflow::DataflowResult;
use crate::analysis::discovery::DiscoveryResult;
use crate::analysis::{
    ClassificationEvidence, ContentKind, ContentRange, FunctionPointerTable, HardwareBitField,
    IdentifiedString, JumpTable, MemoryReference,
};
use crate::annotations::{AnnotatedDataKind, AnnotationFile, RegionKind};
use crate::diagnostic::{Diagnostic, Severity};
use crate::hardware;
use crate::image::{IP12_EXECUTION_BASE, IP12_PROM_SIZE, PromImage};
use crate::vector::{VECTOR_TABLE_SIZE, VectorTable};

#[derive(Clone, Debug, Eq, PartialEq)]
struct ByteFact {
    kind: ContentKind,
    evidence: BTreeSet<ClassificationEvidence>,
}

impl Default for ByteFact {
    fn default() -> Self {
        Self {
            kind: ContentKind::Unknown,
            evidence: BTreeSet::new(),
        }
    }
}

pub(super) struct ClassificationResult {
    pub(super) memory_references: Vec<MemoryReference>,
    pub(super) strings: Vec<IdentifiedString>,
    pub(super) content: Vec<ContentRange>,
    pub(super) diagnostics: Vec<Diagnostic>,
}

pub(super) fn classify(
    image: &PromImage,
    _vectors: &VectorTable,
    annotations: &AnnotationFile,
    discovered: &DiscoveryResult,
    flow: &DataflowResult,
    jump_tables: &[JumpTable],
    function_pointer_tables: &[FunctionPointerTable],
) -> ClassificationResult {
    let mut facts = vec![ByteFact::default(); IP12_PROM_SIZE];
    let mut diagnostics = Vec::new();
    apply_annotations(&mut facts, annotations);
    apply_code(&mut facts, discovered, &mut diagnostics);
    apply_relocated_code(&mut facts, annotations);
    apply_jump_tables(&mut facts, jump_tables, &mut diagnostics);
    apply_function_pointer_tables(&mut facts, function_pointer_tables, &mut diagnostics);
    let memory_references = build_memory_references(flow, discovered);
    let mut strings =
        identify_referenced_strings(image, &mut facts, flow, annotations, &mut diagnostics);
    apply_terminal_code_padding(image, &mut facts, discovered);
    apply_referenced_data(image, &mut facts, flow, discovered);
    apply_prom_pointers(image, &mut facts);
    apply_pointer_table_separators(image, &mut facts);
    apply_padding(image, &mut facts, discovered);
    apply_non_executable_fallback(&mut facts, annotations);
    strings.sort_by_key(|string| string.address);
    ClassificationResult {
        memory_references,
        strings,
        content: consolidate(&facts),
        diagnostics,
    }
}

fn apply_function_pointer_tables(
    facts: &mut [ByteFact],
    tables: &[FunctionPointerTable],
    diagnostics: &mut Vec<Diagnostic>,
) {
    for table in tables {
        for entry in &table.entries {
            let start = offset(entry.location);
            for fact in &mut facts[start..start + 4] {
                if !matches!(fact.kind, ContentKind::Unknown | ContentKind::Data) {
                    diagnostics.push(Diagnostic::new(
                        "function_pointer_table_classification_conflict",
                        Severity::Error,
                        "validated function-pointer table overlaps non-data bytes",
                        Some(entry.location),
                    ));
                    continue;
                }
                fact.kind = ContentKind::Data;
                fact.evidence
                    .insert(ClassificationEvidence::FunctionPointerTable {
                        dispatch: table.dispatch,
                    });
            }
        }
    }
}

fn apply_jump_tables(
    facts: &mut [ByteFact],
    jump_tables: &[JumpTable],
    diagnostics: &mut Vec<Diagnostic>,
) {
    for table in jump_tables {
        for entry in &table.entries {
            let start = offset(entry.location);
            for fact in &mut facts[start..start + 4] {
                if !matches!(fact.kind, ContentKind::Unknown | ContentKind::Data) {
                    diagnostics.push(Diagnostic::new(
                        "jump_table_classification_conflict",
                        Severity::Error,
                        "statically validated jump table overlaps non-data bytes",
                        Some(entry.location),
                    ));
                    continue;
                }
                fact.kind = ContentKind::Data;
                fact.evidence.insert(ClassificationEvidence::JumpTable {
                    dispatch: table.dispatch,
                });
            }
        }
    }
}

fn apply_non_executable_fallback(facts: &mut [ByteFact], annotations: &AnnotationFile) {
    for (index, region) in annotations.regions.iter().enumerate() {
        if region.kind != RegionKind::NonExecutable {
            continue;
        }
        for fact in &mut facts[offset(region.start)..offset(region.end)] {
            if fact.kind == ContentKind::Unknown {
                fact.kind = ContentKind::OpaqueData;
                fact.evidence
                    .insert(ClassificationEvidence::NonExecutableRegion { index });
            }
        }
    }
}

fn apply_prom_pointers(image: &PromImage, facts: &mut [ByteFact]) {
    for start in (0..facts.len().saturating_sub(3)).step_by(4) {
        if facts[start..start + 4]
            .iter()
            .any(|fact| !matches!(fact.kind, ContentKind::Unknown | ContentKind::Data))
        {
            continue;
        }
        let location = crate::address::ImageOffset::new(
            u32::try_from(start).expect("PROM offset fits in u32"),
        );
        let Some(word) = image.canonical().read_word(location).ok() else {
            continue;
        };
        let Some(target) = image.execution_address(VirtualAddress::new(word)) else {
            continue;
        };
        if !target.is_word_aligned() {
            continue;
        }
        for fact in &mut facts[start..start + 4] {
            if fact.kind == ContentKind::Unknown {
                fact.kind = ContentKind::Data;
            }
            fact.evidence
                .insert(ClassificationEvidence::PromPointer { target });
        }
    }
}

fn apply_terminal_code_padding(
    image: &PromImage,
    facts: &mut [ByteFact],
    discovered: &DiscoveryResult,
) {
    let bytes = image.canonical().bytes();
    let mut start = 0;
    while start < facts.len() {
        if facts[start].kind != ContentKind::Unknown || !matches!(bytes[start], 0x00 | 0xff) {
            start += 1;
            continue;
        }
        let byte = bytes[start];
        let mut end = start + 1;
        while end < facts.len() && bytes[end] == byte && facts[end].kind == ContentKind::Unknown {
            end += 1;
        }
        let start_address = address(start);
        let end_address = address(end);
        let terminator = preceding_code_terminator(start, facts, discovered);
        if let Some(after) = terminator
            && start_address.is_word_aligned()
            && end_address.is_word_aligned()
            && facts
                .get(end)
                .is_some_and(|fact| fact.kind == ContentKind::Instruction)
        {
            for fact in &mut facts[start..end] {
                fact.kind = ContentKind::Padding;
                fact.evidence
                    .insert(ClassificationEvidence::FillPattern { byte });
                fact.evidence.insert(ClassificationEvidence::CodeAlignment {
                    after,
                    before: end_address,
                });
            }
        }
        start = end;
    }
}

fn apply_pointer_table_separators(image: &PromImage, facts: &mut [ByteFact]) {
    let bytes = image.canonical().bytes();
    let mut start = 4;
    while start + 4 < facts.len() {
        if start & 3 != 0
            || facts[start].kind != ContentKind::Unknown
            || bytes[start..start + 4] != [0, 0, 0, 0]
            || !has_prom_pointer_evidence(&facts[start - 4])
        {
            start += 1;
            continue;
        }
        let mut end = start;
        while end + 4 <= facts.len()
            && end - start < 8
            && facts[end..end + 4]
                .iter()
                .all(|fact| fact.kind == ContentKind::Unknown)
            && bytes[end..end + 4] == [0, 0, 0, 0]
        {
            end += 4;
        }
        if end < facts.len() && has_prom_pointer_evidence(&facts[end]) {
            let previous = address(start - 4);
            let next = address(end);
            for fact in &mut facts[start..end] {
                fact.kind = ContentKind::Data;
                fact.evidence
                    .insert(ClassificationEvidence::PointerTableSeparator { previous, next });
            }
        }
        start = end.max(start + 4);
    }
}

fn has_prom_pointer_evidence(fact: &ByteFact) -> bool {
    fact.evidence
        .iter()
        .any(|evidence| matches!(evidence, ClassificationEvidence::PromPointer { .. }))
}

fn apply_relocated_code(facts: &mut [ByteFact], annotations: &AnnotationFile) {
    for (index, range) in annotations.relocated_code.iter().enumerate() {
        for fact in &mut facts[offset(range.source_start)..offset(range.source_end)] {
            debug_assert_eq!(fact.kind, ContentKind::Instruction);
            fact.evidence
                .insert(ClassificationEvidence::RelocatedCode { index });
        }
    }
}

fn apply_annotations(facts: &mut [ByteFact], annotations: &AnnotationFile) {
    for (index, range) in annotations.data_ranges.iter().enumerate() {
        let kind = match range.kind {
            AnnotatedDataKind::Data => ContentKind::Data,
            AnnotatedDataKind::String => ContentKind::String,
            AnnotatedDataKind::Padding => ContentKind::Padding,
        };
        let start = offset(range.start);
        let end = offset(range.end);
        for fact in &mut facts[start..end] {
            fact.kind = kind;
            fact.evidence
                .insert(ClassificationEvidence::Annotation { index });
        }
    }
}

fn apply_code(
    facts: &mut [ByteFact],
    discovered: &DiscoveryResult,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for address in discovered.instructions.keys() {
        let start = offset(*address);
        let evidence =
            if address.value() < IP12_EXECUTION_BASE.value().wrapping_add(VECTOR_TABLE_SIZE) {
                ClassificationEvidence::FirmwareVector
            } else if let Some((root, after)) = discovered.structural_code_sources.get(address) {
                ClassificationEvidence::DeadFallthroughCode {
                    root: *root,
                    after: *after,
                }
            } else {
                ClassificationEvidence::ReachableCode
            };
        for fact in &mut facts[start..start + 4] {
            if !matches!(fact.kind, ContentKind::Unknown | ContentKind::Instruction) {
                diagnostics.push(Diagnostic::new(
                    "code_classification_conflict",
                    Severity::Error,
                    "reachable instruction overlaps strict non-code bytes",
                    Some(*address),
                ));
            }
            fact.kind = ContentKind::Instruction;
            fact.evidence.insert(evidence.clone());
        }
    }
}

fn build_memory_references(
    flow: &DataflowResult,
    discovered: &DiscoveryResult,
) -> Vec<MemoryReference> {
    let mut output = Vec::new();
    for (instruction, targets) in &flow.memory_targets {
        let Some(memory) = discovered
            .instructions
            .get(instruction)
            .and_then(|decoded| decoded.memory)
        else {
            continue;
        };
        for target in targets {
            let physical = PromImage::physical_address(*target);
            output.push(MemoryReference {
                instruction: *instruction,
                kind: memory.kind,
                width: memory.width,
                target_virtual: *target,
                target_physical: physical,
                is_mmio: physical.is_some_and(hardware::is_ip12_mmio),
                hardware_symbol: physical.and_then(hardware::symbol).map(str::to_owned),
                hardware_bit_fields: physical.map_or_else(Vec::new, |address| {
                    hardware::bit_fields(address)
                        .iter()
                        .map(|(name, mask)| HardwareBitField {
                            name: (*name).to_owned(),
                            mask: *mask,
                        })
                        .collect()
                }),
            });
        }
    }
    output
}

fn identify_referenced_strings(
    image: &PromImage,
    facts: &mut [ByteFact],
    flow: &DataflowResult,
    annotations: &AnnotationFile,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<IdentifiedString> {
    let mut strings: BTreeMap<VirtualAddress, (String, BTreeSet<VirtualAddress>)> = BTreeMap::new();
    let mut candidates = BTreeSet::new();
    for (instruction, targets) in &flow.memory_targets {
        for target in targets {
            candidates.insert((
                *target,
                *instruction,
                ClassificationEvidence::MemoryReference { from: *instruction },
            ));
        }
    }
    for instruction in &flow.instruction_facts {
        for constant in &instruction.constants {
            candidates.insert((
                VirtualAddress::new(constant.value),
                instruction.address,
                ClassificationEvidence::ConstantAddress {
                    from: instruction.address,
                },
            ));
        }
    }
    for transfer in &flow.transfer_facts {
        for constant in &transfer.constants {
            candidates.insert((
                VirtualAddress::new(constant.value),
                transfer.instruction,
                ClassificationEvidence::PostDelayConstantAddress {
                    from: transfer.instruction,
                },
            ));
        }
    }
    for (raw_address, reference, evidence) in candidates {
        let Some(address) = image.execution_address(raw_address) else {
            continue;
        };
        let start = offset(address);
        if facts[start].kind == ContentKind::Instruction {
            continue;
        }
        if let Some(container) = containing_string(&strings, address) {
            let length = strings.get(&container).map_or(0, |(value, _)| value.len());
            mark_string_facts(facts, offset(container), length, &evidence);
            if let Some((_, references)) = strings.get_mut(&container) {
                references.insert(reference);
            }
            continue;
        }
        if let Some(value) = read_ascii_string(&image.canonical().bytes()[start..], 1) {
            let length = value.len();
            mark_string_facts(facts, start, length, &evidence);
            strings
                .entry(address)
                .or_insert_with(|| (value, BTreeSet::new()))
                .1
                .insert(reference);
        }
    }
    identify_string_pool_neighbors(image, facts, &mut strings);
    for (index, range) in annotations.data_ranges.iter().enumerate() {
        if range.kind != AnnotatedDataKind::String {
            continue;
        }
        let bytes = &image.canonical().bytes()[offset(range.start)..offset(range.end)];
        let value_bytes = bytes.split(|byte| *byte == 0).next().unwrap_or_default();
        if value_bytes.iter().all(u8::is_ascii) {
            let value = String::from_utf8_lossy(value_bytes).into_owned();
            strings
                .entry(range.start)
                .or_insert_with(|| (value, BTreeSet::new()));
        } else {
            diagnostics.push(
                Diagnostic::new(
                    "annotated_string_not_ascii",
                    Severity::Warning,
                    format!("string annotation {index} contains non-ASCII bytes"),
                    Some(range.start),
                )
                .with_detail("annotation", index.to_string()),
            );
        }
    }
    strings
        .into_iter()
        .map(|(address, (value, references))| IdentifiedString {
            address,
            length: value.len(),
            value,
            references: references.into_iter().collect(),
        })
        .collect()
}

fn identify_string_pool_neighbors(
    image: &PromImage,
    facts: &mut [ByteFact],
    strings: &mut BTreeMap<VirtualAddress, (String, BTreeSet<VirtualAddress>)>,
) {
    let bytes = image.canonical().bytes();
    let mut pending: BTreeSet<VirtualAddress> = strings.keys().copied().collect();
    while let Some(previous) = pending.pop_first() {
        let Some(length) = strings.get(&previous).map(|(value, _)| value.len()) else {
            continue;
        };
        let raw_end = offset(previous).saturating_add(length).saturating_add(1);
        let candidate = raw_end.saturating_add(3) & !3;
        if candidate >= bytes.len()
            || bytes[raw_end..candidate]
                .iter()
                .any(|byte| !matches!(*byte, 0x00 | 0xff))
            || facts[raw_end..candidate]
                .iter()
                .any(|fact| !matches!(fact.kind, ContentKind::Unknown | ContentKind::Padding))
            || facts[candidate].kind != ContentKind::Unknown
        {
            continue;
        }
        let Some(value) = read_ascii_string(&bytes[candidate..], 4) else {
            continue;
        };
        let end = candidate.saturating_add(value.len()).saturating_add(1);
        if end > facts.len()
            || facts[candidate..end]
                .iter()
                .any(|fact| fact.kind != ContentKind::Unknown)
        {
            continue;
        }
        let address = address(candidate);
        let evidence = ClassificationEvidence::StringPoolNeighbor { after: previous };
        mark_string_facts(facts, candidate, value.len(), &evidence);
        strings.insert(address, (value, BTreeSet::new()));
        pending.insert(address);
    }
}

fn containing_string(
    strings: &BTreeMap<VirtualAddress, (String, BTreeSet<VirtualAddress>)>,
    address: VirtualAddress,
) -> Option<VirtualAddress> {
    let (start, (value, _)) = strings.range(..=address).next_back()?;
    let end = start.wrapping_add(u32::try_from(value.len()).ok()?);
    (address <= end).then_some(*start)
}

fn mark_string_facts(
    facts: &mut [ByteFact],
    start: usize,
    length: usize,
    evidence: &ClassificationEvidence,
) {
    for fact in &mut facts[start..=start + length] {
        if fact.kind == ContentKind::Unknown {
            fact.kind = ContentKind::String;
        }
        if fact.kind == ContentKind::String {
            fact.evidence
                .insert(ClassificationEvidence::StringHeuristic);
            fact.evidence.insert(evidence.clone());
        }
    }
}

fn apply_referenced_data(
    image: &PromImage,
    facts: &mut [ByteFact],
    flow: &DataflowResult,
    discovered: &DiscoveryResult,
) {
    for (instruction_address, targets) in &flow.memory_targets {
        let width = discovered
            .instructions
            .get(instruction_address)
            .and_then(|instruction| instruction.memory)
            .map_or(1, |memory| match memory.width {
                crate::mips::MemoryWidth::Byte => 1,
                crate::mips::MemoryWidth::Halfword => 2,
                crate::mips::MemoryWidth::Word
                | crate::mips::MemoryWidth::WordLeft
                | crate::mips::MemoryWidth::WordRight => 4,
            });
        for target in targets {
            let Some(address) = image.execution_address(*target) else {
                continue;
            };
            let start = offset(address);
            let end = start.saturating_add(width).min(facts.len());
            for fact in &mut facts[start..end] {
                if fact.kind == ContentKind::Unknown {
                    fact.kind = ContentKind::Data;
                    fact.evidence
                        .insert(ClassificationEvidence::MemoryReference {
                            from: *instruction_address,
                        });
                }
            }
        }
    }
}

fn apply_padding(image: &PromImage, facts: &mut [ByteFact], discovered: &DiscoveryResult) {
    let bytes = image.canonical().bytes();
    let mut start = 0;
    while start < bytes.len() {
        if facts[start].kind != ContentKind::Unknown || !matches!(bytes[start], 0x00 | 0xff) {
            start += 1;
            continue;
        }
        let byte = bytes[start];
        let mut end = start + 1;
        while end < bytes.len() && bytes[end] == byte && facts[end].kind == ContentKind::Unknown {
            end += 1;
        }
        let start_address = address(start);
        let end_address = address(end);
        let code_terminator = preceding_code_terminator(start, facts, discovered);
        let code_alignment = code_terminator.is_some()
            && start_address.is_word_aligned()
            && end_address.is_word_aligned()
            && facts
                .get(end)
                .is_some_and(|fact| fact.kind != ContentKind::Unknown);
        let string_alignment = facts
            .get(start.wrapping_sub(1))
            .is_some_and(|fact| fact.kind == ContentKind::String)
            && end_address.is_word_aligned()
            && facts
                .get(end)
                .is_some_and(|fact| fact.kind != ContentKind::Unknown);
        if end - start >= 16 || code_alignment || string_alignment {
            for fact in &mut facts[start..end] {
                fact.kind = ContentKind::Padding;
                fact.evidence
                    .insert(ClassificationEvidence::FillPattern { byte });
                if let Some(after) = code_terminator.filter(|_| code_alignment) {
                    fact.evidence.insert(ClassificationEvidence::CodeAlignment {
                        after,
                        before: end_address,
                    });
                }
                if string_alignment {
                    fact.evidence
                        .insert(ClassificationEvidence::StringAlignment {
                            before: end_address,
                        });
                }
            }
        }
        start = end;
    }
}

fn preceding_code_terminator(
    start: usize,
    facts: &[ByteFact],
    discovered: &DiscoveryResult,
) -> Option<VirtualAddress> {
    if start >= 4 && facts[start - 4].kind == ContentKind::Instruction {
        let candidate = address(start - 4);
        if discovered
            .instructions
            .get(&candidate)
            .is_some_and(|instruction| matches!(instruction.flow, crate::mips::Flow::Exception))
        {
            return Some(candidate);
        }
    }
    if start < 8
        || facts[start - 8..start]
            .iter()
            .any(|fact| fact.kind != ContentKind::Instruction)
    {
        return None;
    }
    let candidate = address(start - 8);
    discovered
        .instructions
        .get(&candidate)
        .is_some_and(|instruction| {
            matches!(
                instruction.flow,
                crate::mips::Flow::DirectJump { .. } | crate::mips::Flow::IndirectJump { .. }
            )
        })
        .then_some(candidate)
}

fn consolidate(facts: &[ByteFact]) -> Vec<ContentRange> {
    let mut ranges = Vec::new();
    let mut start = 0;
    while start < facts.len() {
        let mut end = start + 1;
        while end < facts.len() && facts[end] == facts[start] {
            end += 1;
        }
        ranges.push(ContentRange {
            start: IP12_EXECUTION_BASE
                .wrapping_add(u32::try_from(start).expect("PROM offset fits in u32")),
            end: IP12_EXECUTION_BASE
                .wrapping_add(u32::try_from(end).expect("PROM offset fits in u32")),
            kind: facts[start].kind,
            evidence: facts[start].evidence.iter().cloned().collect(),
        });
        start = end;
    }
    ranges
}

fn read_ascii_string(bytes: &[u8], minimum_length: usize) -> Option<String> {
    let end = bytes.iter().position(|byte| *byte == 0)?;
    if end < minimum_length
        || !bytes[..end]
            .iter()
            .all(|byte| byte.is_ascii_graphic() || matches!(*byte, b' ' | b'\t' | b'\n' | b'\r'))
    {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
}

fn offset(address: VirtualAddress) -> usize {
    ImageOffset::new(address.value().wrapping_sub(IP12_EXECUTION_BASE.value())).as_usize()
}

fn address(offset: usize) -> VirtualAddress {
    IP12_EXECUTION_BASE.wrapping_add(u32::try_from(offset).expect("PROM offset fits in u32"))
}
