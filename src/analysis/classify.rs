use std::collections::{BTreeMap, BTreeSet};

use crate::address::{ImageOffset, VirtualAddress};
use crate::analysis::dataflow::DataflowResult;
use crate::analysis::discovery::{DiscoveryResult, normalize_code_target};
use crate::analysis::{
    ClassificationEvidence, ContentKind, ContentRange, IdentifiedString, MemoryReference,
};
use crate::annotations::{AnnotatedDataKind, AnnotationFile};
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
) -> ClassificationResult {
    let mut facts = vec![ByteFact::default(); IP12_PROM_SIZE];
    let mut diagnostics = Vec::new();
    apply_annotations(&mut facts, annotations);
    apply_code(&mut facts, discovered, &mut diagnostics);
    let memory_references = build_memory_references(flow, discovered);
    let mut strings =
        identify_referenced_strings(image, &mut facts, flow, annotations, &mut diagnostics);
    apply_referenced_data(image, &mut facts, flow, discovered);
    apply_padding(image, &mut facts);
    strings.sort_by_key(|string| string.address);
    ClassificationResult {
        memory_references,
        strings,
        content: consolidate(&facts),
        diagnostics,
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
    for (raw_address, reference, evidence) in candidates {
        let Some(address) = normalize_code_target(image, raw_address) else {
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
        if let Some(value) = read_ascii_string(&image.canonical().bytes()[start..]) {
            let length = value.len();
            mark_string_facts(facts, start, length, &evidence);
            strings
                .entry(address)
                .or_insert_with(|| (value, BTreeSet::new()))
                .1
                .insert(reference);
        }
    }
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
            let Some(address) = normalize_code_target(image, *target) else {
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

fn apply_padding(image: &PromImage, facts: &mut [ByteFact]) {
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
        if end - start >= 16 {
            for fact in &mut facts[start..end] {
                fact.kind = ContentKind::Padding;
                fact.evidence
                    .insert(ClassificationEvidence::FillPattern { byte });
            }
        }
        start = end;
    }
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

fn read_ascii_string(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|byte| *byte == 0)?;
    if end < 4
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
