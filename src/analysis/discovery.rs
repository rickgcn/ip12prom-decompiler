use std::collections::{BTreeMap, BTreeSet};

use crate::address::VirtualAddress;
use crate::analysis::{EntryPoint, EntryPointSource};
use crate::annotations::{AnnotationFile, RelocationExecutionAnnotation};
use crate::diagnostic::{Diagnostic, Severity};
use crate::image::{IP12_EXECUTION_REGION, ImageError, PromImage};
use crate::mips::{DecodedInstruction, Flow, decode};
use crate::vector::VectorTable;

const MAX_DEAD_FALLTHROUGH_BYTES: u32 = 256;

pub(super) struct DiscoveryResult {
    pub(super) instructions: BTreeMap<VirtualAddress, DecodedInstruction>,
    pub(super) entries: BTreeMap<VirtualAddress, BTreeSet<EntryPointSource>>,
    pub(super) roots: BTreeSet<VirtualAddress>,
    pub(super) flow_roots: BTreeSet<VirtualAddress>,
    pub(super) structural_code_sources: BTreeMap<VirtualAddress, (VirtualAddress, VirtualAddress)>,
    pub(super) diagnostics: Vec<Diagnostic>,
}

pub(super) fn discover(
    image: &PromImage,
    vectors: &VectorTable,
    annotations: &AnnotationFile,
    resolved_targets: &BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>>,
) -> Result<DiscoveryResult, ImageError> {
    let mut state = DiscoveryState {
        image,
        annotations,
        resolved_targets,
        instructions: BTreeMap::new(),
        entries: BTreeMap::new(),
        roots: BTreeSet::new(),
        flow_roots: BTreeSet::new(),
        pending: BTreeSet::new(),
        diagnostics: Vec::new(),
        structural_code_sources: BTreeMap::new(),
    };
    for slot in &vectors.slots {
        state.roots.insert(slot.address);
        state.flow_roots.insert(slot.address);
        state.pending.insert(slot.address);
        let source = if slot.index == 0 {
            EntryPointSource::ResetVector
        } else {
            EntryPointSource::FirmwareVector { index: slot.index }
        };
        state.add_entry(slot.target, source);
    }
    for (index, function) in annotations.functions.iter().enumerate() {
        state.add_entry(function.address, EntryPointSource::Annotation { index });
    }
    for seed in &annotations.code_seeds {
        state.roots.insert(seed.address);
        state.flow_roots.insert(seed.address);
        state.pending.insert(seed.address);
    }
    for relocated in &annotations.relocated_code {
        state.roots.insert(relocated.source_start);
        state.flow_roots.insert(relocated.source_start);
        state.pending.insert(relocated.source_start);
        if let RelocationExecutionAnnotation::IndirectTransfer { continuation, .. } =
            &relocated.execution
        {
            state.roots.insert(*continuation);
            state.flow_roots.insert(*continuation);
            state.pending.insert(*continuation);
        }
    }
    for continuation in &annotations.register_continuations {
        state.roots.insert(continuation.address);
        state.flow_roots.insert(continuation.address);
        state.pending.insert(continuation.address);
    }
    while let Some(start) = state.pending.pop_first() {
        state.trace(start)?;
    }
    state.discover_dead_fallthroughs()?;
    for (address, sources) in &state.entries {
        let annotation_only = sources
            .iter()
            .all(|source| matches!(source, EntryPointSource::Annotation { .. }));
        if annotation_only {
            state.flow_roots.insert(*address);
        }
    }
    Ok(DiscoveryResult {
        instructions: state.instructions,
        entries: state.entries,
        roots: state.roots,
        flow_roots: state.flow_roots,
        structural_code_sources: state.structural_code_sources,
        diagnostics: state.diagnostics,
    })
}

pub(super) fn public_entry_points(
    discovered: &DiscoveryResult,
    annotations: &AnnotationFile,
) -> Vec<EntryPoint> {
    discovered
        .entries
        .iter()
        .map(|(address, sources)| EntryPoint {
            address: *address,
            name: annotations
                .functions
                .iter()
                .find(|function| function.address == *address)
                .and_then(|function| function.name.clone()),
            sources: sources.iter().cloned().collect(),
        })
        .collect()
}

struct DiscoveryState<'a> {
    image: &'a PromImage,
    annotations: &'a AnnotationFile,
    resolved_targets: &'a BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>>,
    instructions: BTreeMap<VirtualAddress, DecodedInstruction>,
    entries: BTreeMap<VirtualAddress, BTreeSet<EntryPointSource>>,
    roots: BTreeSet<VirtualAddress>,
    flow_roots: BTreeSet<VirtualAddress>,
    pending: BTreeSet<VirtualAddress>,
    diagnostics: Vec<Diagnostic>,
    structural_code_sources: BTreeMap<VirtualAddress, (VirtualAddress, VirtualAddress)>,
}

impl DiscoveryState<'_> {
    fn discover_dead_fallthroughs(&mut self) -> Result<(), ImageError> {
        let mut rejected = BTreeSet::new();
        while let Some((root, after)) = self.next_dead_fallthrough(&rejected)? {
            rejected.insert(root);
            let previous: BTreeSet<_> = self.instructions.keys().copied().collect();
            self.roots.insert(root);
            self.flow_roots.insert(root);
            self.pending.insert(root);
            while let Some(start) = self.pending.pop_first() {
                self.trace(start)?;
            }
            for address in self.instructions.keys().copied() {
                if !previous.contains(&address) {
                    self.structural_code_sources
                        .entry(address)
                        .or_insert((root, after));
                }
            }
        }
        Ok(())
    }

    fn next_dead_fallthrough(
        &self,
        rejected: &BTreeSet<VirtualAddress>,
    ) -> Result<Option<(VirtualAddress, VirtualAddress)>, ImageError> {
        for (after, instruction) in &self.instructions {
            let maximum_bytes = match instruction.flow {
                Flow::DirectJump { .. } => MAX_DEAD_FALLTHROUGH_BYTES,
                Flow::IndirectJump { .. } => 4,
                _ => continue,
            };
            let root = after.wrapping_add(8);
            if rejected.contains(&root)
                || self.instructions.contains_key(&root)
                || !self.valid_dead_fallthrough(root, maximum_bytes)?
            {
                continue;
            }
            return Ok(Some((root, *after)));
        }
        Ok(None)
    }

    fn valid_dead_fallthrough(
        &self,
        start: VirtualAddress,
        maximum_bytes: u32,
    ) -> Result<bool, ImageError> {
        let Some(end) = self
            .instructions
            .range(start..)
            .next()
            .map(|(address, _)| *address)
        else {
            return Ok(false);
        };
        let bytes = end.value().wrapping_sub(start.value());
        if bytes == 0 || bytes > maximum_bytes || bytes & 3 != 0 {
            return Ok(false);
        }
        let mut address = start;
        let mut meaningful = false;
        while address < end {
            if forced_non_code_range(self.annotations, address).is_some() {
                return Ok(false);
            }
            let Some(location) = self.image.resolve_in(IP12_EXECUTION_REGION, address) else {
                return Ok(false);
            };
            let word = self.image.canonical().read_word(location.image_offset)?;
            let decoded = decode(address, word);
            if !decoded.is_valid() {
                return Ok(false);
            }
            meaningful |= word != 0;
            address = address.wrapping_add(4);
        }
        Ok(meaningful)
    }

    fn add_entry(&mut self, address: VirtualAddress, source: EntryPointSource) {
        if let Some(normalized) = self.image.execution_address(address) {
            self.entries.entry(normalized).or_default().insert(source);
            self.roots.insert(normalized);
            self.pending.insert(normalized);
        } else {
            self.diagnostics.push(Diagnostic::new(
                "entry_point_outside_prom",
                Severity::Warning,
                format!("function-entry evidence targets {address} outside the PROM"),
                Some(address),
            ));
        }
    }

    fn trace(&mut self, start: VirtualAddress) -> Result<(), ImageError> {
        let mut address = start;
        loop {
            if self.instructions.contains_key(&address) {
                return Ok(());
            }
            let Some(location) = self.image.resolve_in(IP12_EXECUTION_REGION, address) else {
                self.diagnostics.push(Diagnostic::new(
                    "code_target_outside_prom",
                    Severity::Warning,
                    format!("control-flow target {address} is outside the PROM"),
                    Some(address),
                ));
                return Ok(());
            };
            if !address.is_word_aligned() {
                self.diagnostics.push(Diagnostic::new(
                    "unaligned_code_target",
                    Severity::Warning,
                    format!("control-flow target {address} is not word aligned"),
                    Some(address),
                ));
                return Ok(());
            }
            if let Some((kind, index)) = forced_non_code_range(self.annotations, address) {
                self.diagnostics.push(
                    Diagnostic::new(
                        "code_data_conflict",
                        Severity::Error,
                        format!("reachable code enters strict {kind} annotation {index}"),
                        Some(address),
                    )
                    .with_detail("annotation", index.to_string())
                    .with_detail("kind", kind),
                );
                return Ok(());
            }
            let word = self.image.canonical().read_word(location.image_offset)?;
            let decoded = decode(address, word);
            if !decoded.is_valid() {
                self.diagnostics.push(
                    Diagnostic::new(
                        "invalid_reachable_instruction",
                        Severity::Warning,
                        format!("reachable word 0x{word:08x} is not a valid MIPS-I encoding"),
                        Some(address),
                    )
                    .with_detail("word", format!("0x{word:08x}")),
                );
                return Ok(());
            }
            let flow = decoded.flow.clone();
            self.instructions.insert(address, decoded);
            if flow.has_delay_slot() {
                self.insert_delay_slot(address.wrapping_add(4))?;
            }
            match flow {
                Flow::Sequential => address = address.wrapping_add(4),
                Flow::Conditional { target, link } => {
                    if link {
                        self.add_entry(target, EntryPointSource::BranchAndLink { from: address });
                    } else {
                        self.enqueue_target(target, address);
                    }
                    self.enqueue_target(address.wrapping_add(8), address);
                    return Ok(());
                }
                Flow::DirectJump { target } => {
                    self.enqueue_target(target, address);
                    return Ok(());
                }
                Flow::DirectCall { target } => {
                    self.add_entry(target, EntryPointSource::DirectCall { from: address });
                    self.enqueue_target(address.wrapping_add(8), address);
                    return Ok(());
                }
                Flow::IndirectJump { .. } => {
                    if let Some(targets) = self.resolved_targets.get(&address) {
                        for target in targets {
                            self.enqueue_target(*target, address);
                        }
                    }
                    return Ok(());
                }
                Flow::IndirectCall { .. } => {
                    if let Some(targets) = self.resolved_targets.get(&address) {
                        for target in targets {
                            self.add_entry(
                                *target,
                                EntryPointSource::IndirectCall { from: address },
                            );
                        }
                    }
                    self.enqueue_target(address.wrapping_add(8), address);
                    return Ok(());
                }
                Flow::Exception => return Ok(()),
            }
        }
    }

    fn insert_delay_slot(&mut self, address: VirtualAddress) -> Result<(), ImageError> {
        if self.instructions.contains_key(&address) {
            return Ok(());
        }
        let Some(location) = self.image.resolve_in(IP12_EXECUTION_REGION, address) else {
            self.diagnostics.push(Diagnostic::new(
                "delay_slot_outside_prom",
                Severity::Error,
                "control-transfer delay slot is outside the PROM",
                Some(address),
            ));
            return Ok(());
        };
        let word = self.image.canonical().read_word(location.image_offset)?;
        let decoded = decode(address, word);
        if !decoded.is_valid() {
            self.diagnostics.push(
                Diagnostic::new(
                    "invalid_delay_instruction",
                    Severity::Warning,
                    format!("delay-slot word 0x{word:08x} is not a valid MIPS-I encoding"),
                    Some(address),
                )
                .with_detail("word", format!("0x{word:08x}")),
            );
        }
        if decoded.flow.has_delay_slot() {
            self.diagnostics.push(Diagnostic::new(
                "control_transfer_in_delay_slot",
                Severity::Warning,
                "a control transfer appears in an architectural delay slot",
                Some(address),
            ));
        }
        self.instructions.insert(address, decoded);
        Ok(())
    }

    fn enqueue_target(&mut self, target: VirtualAddress, from: VirtualAddress) {
        if let Some(normalized) = self.image.execution_address(target) {
            self.pending.insert(normalized);
        } else {
            self.diagnostics.push(
                Diagnostic::new(
                    "code_target_outside_prom",
                    Severity::Warning,
                    format!("control transfer at {from} targets {target} outside the PROM"),
                    Some(from),
                )
                .with_detail("target", target.to_string()),
            );
        }
    }
}

fn forced_non_code_range(
    annotations: &AnnotationFile,
    address: VirtualAddress,
) -> Option<(&'static str, usize)> {
    if let Some(index) = annotations
        .data_ranges
        .iter()
        .position(|range| address >= range.start && address < range.end)
    {
        return Some(("data_range", index));
    }
    annotations
        .non_executable_region(address)
        .map(|index| ("non_executable_region", index))
}
