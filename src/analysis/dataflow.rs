use std::collections::{BTreeMap, BTreeSet};

use crate::address::VirtualAddress;
use crate::analysis::discovery::DiscoveryResult;
use crate::analysis::{AnalysisError, InstructionFacts, KnownRegisterValue, TransferFacts};
use crate::annotations::AnnotationFile;
use crate::diagnostic::{Diagnostic, Severity};
use crate::image::{IP12_EXECUTION_REGION, PromImage};
use crate::mips::{
    DecodedInstruction, Flow, LoadExtension, MemoryAccessKind, MemoryWidth, Register,
    ValueExpression,
};

const MAX_OBSERVED_CONSTANTS: usize = 32;

#[derive(Clone, Debug, Eq, PartialEq)]
struct AbstractValue {
    constants: BTreeSet<u32>,
    includes_unknown: bool,
    saturated: bool,
}

impl AbstractValue {
    fn unknown() -> Self {
        Self {
            constants: BTreeSet::new(),
            includes_unknown: true,
            saturated: false,
        }
    }

    fn constant(value: u32) -> Self {
        Self {
            constants: BTreeSet::from([value]),
            includes_unknown: false,
            saturated: false,
        }
    }

    fn with_unknown(includes_unknown: bool) -> Self {
        Self {
            constants: BTreeSet::new(),
            includes_unknown,
            saturated: false,
        }
    }

    fn saturated() -> Self {
        Self {
            constants: BTreeSet::new(),
            includes_unknown: true,
            saturated: true,
        }
    }

    fn widened(previous: &Self, incoming: &Self) -> Self {
        let mut value = Self {
            constants: previous
                .constants
                .union(&incoming.constants)
                .copied()
                .collect(),
            includes_unknown: true,
            saturated: true,
        };
        value.limit();
        value
    }

    fn exact(&self) -> Option<u32> {
        (!self.includes_unknown && self.constants.len() == 1)
            .then(|| self.constants.first().copied())
            .flatten()
    }

    fn insert(&mut self, value: u32) {
        if self.saturated {
            return;
        }
        self.constants.insert(value);
        self.limit();
    }

    fn join(&mut self, incoming: &Self) -> bool {
        let previous = self.clone();
        if self.saturated {
            return false;
        }
        if incoming.saturated {
            *self = Self::widened(self, incoming);
            return *self != previous;
        }
        self.includes_unknown |= incoming.includes_unknown;
        self.constants.extend(&incoming.constants);
        self.limit();
        *self != previous
    }

    fn limit(&mut self) {
        if self.constants.len() > MAX_OBSERVED_CONSTANTS {
            self.constants.clear();
            self.includes_unknown = true;
            self.saturated = true;
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RegisterState {
    values: [AbstractValue; 32],
}

impl RegisterState {
    fn unknown() -> Self {
        let mut values = std::array::from_fn(|_| AbstractValue::unknown());
        values[Register::ZERO.index()] = AbstractValue::constant(0);
        Self { values }
    }

    fn get(&self, register: Register) -> &AbstractValue {
        &self.values[register.index()]
    }

    fn set(&mut self, register: Register, value: AbstractValue) {
        if register != Register::ZERO {
            self.values[register.index()] = value;
        }
    }

    fn join(&mut self, incoming: &Self) -> bool {
        let mut changed = false;
        for (current, new) in self.values.iter_mut().zip(&incoming.values) {
            changed |= current.join(new);
        }
        self.values[Register::ZERO.index()] = AbstractValue::constant(0);
        changed
    }

    fn kill_after_call(&mut self) {
        for index in 1_u8..32 {
            let register = Register::new(index);
            if !(16..=23).contains(&index)
                && !matches!(register, Register::GP | Register::SP | Register::FP)
            {
                self.set(register, AbstractValue::unknown());
            }
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum PendingTransfer {
    Conditional {
        origin: VirtualAddress,
        target: VirtualAddress,
        link: bool,
    },
    Jump {
        origin: VirtualAddress,
        target: VirtualAddress,
    },
    Call {
        origin: VirtualAddress,
        target: VirtualAddress,
    },
    IndirectJump {
        origin: VirtualAddress,
        targets: Vec<VirtualAddress>,
    },
    IndirectCall {
        origin: VirtualAddress,
        targets: Vec<VirtualAddress>,
    },
}

impl PendingTransfer {
    const fn origin(&self) -> VirtualAddress {
        match self {
            Self::Conditional { origin, .. }
            | Self::Jump { origin, .. }
            | Self::Call { origin, .. }
            | Self::IndirectJump { origin, .. }
            | Self::IndirectCall { origin, .. } => *origin,
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Node {
    address: VirtualAddress,
    pending: Option<PendingTransfer>,
}

pub(super) struct DataflowResult {
    pub(super) instruction_facts: Vec<InstructionFacts>,
    pub(super) indirect_targets: BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>>,
    pub(super) raw_indirect_targets: BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>>,
    pub(super) transfer_facts: Vec<TransferFacts>,
    pub(super) memory_targets: BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>>,
    pub(super) diagnostics: Vec<Diagnostic>,
}

pub(super) fn propagate(
    image: &PromImage,
    discovered: &DiscoveryResult,
    annotations: &AnnotationFile,
) -> Result<DataflowResult, AnalysisError> {
    let mut engine = Engine {
        image,
        annotations,
        instructions: &discovered.instructions,
        states: BTreeMap::new(),
        pending_nodes: BTreeSet::new(),
        instruction_inputs: BTreeMap::new(),
        indirect_targets: BTreeMap::new(),
        raw_indirect_targets: BTreeMap::new(),
        transfer_states: BTreeMap::new(),
        memory_targets: BTreeMap::new(),
        diagnostics: Vec::new(),
        transitions: 0,
        transition_limit: discovered.instructions.len().saturating_mul(1024).max(4096),
    };
    for root in &discovered.flow_roots {
        engine.enqueue(
            Node {
                address: *root,
                pending: None,
            },
            RegisterState::unknown(),
        );
    }
    while let Some(node) = engine.pending_nodes.pop_first() {
        engine.transitions += 1;
        if engine.transitions > engine.transition_limit {
            return Err(AnalysisError::DataflowDidNotConverge {
                iterations: engine.transitions,
            });
        }
        engine.process(&node);
    }
    let instruction_facts = engine
        .instruction_inputs
        .into_iter()
        .map(|(address, state)| InstructionFacts {
            address,
            constants: known_register_values(&state),
        })
        .collect();
    let transfer_facts = engine
        .transfer_states
        .into_iter()
        .map(|(instruction, state)| TransferFacts {
            instruction,
            delay_slot: instruction.wrapping_add(4),
            constants: known_register_values(&state),
        })
        .collect();
    Ok(DataflowResult {
        instruction_facts,
        indirect_targets: engine.indirect_targets,
        raw_indirect_targets: engine.raw_indirect_targets,
        transfer_facts,
        memory_targets: engine.memory_targets,
        diagnostics: engine.diagnostics,
    })
}

struct Engine<'a> {
    image: &'a PromImage,
    annotations: &'a AnnotationFile,
    instructions: &'a BTreeMap<VirtualAddress, DecodedInstruction>,
    states: BTreeMap<Node, RegisterState>,
    pending_nodes: BTreeSet<Node>,
    instruction_inputs: BTreeMap<VirtualAddress, RegisterState>,
    indirect_targets: BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>>,
    raw_indirect_targets: BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>>,
    transfer_states: BTreeMap<VirtualAddress, RegisterState>,
    memory_targets: BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>>,
    diagnostics: Vec<Diagnostic>,
    transitions: usize,
    transition_limit: usize,
}

impl Engine<'_> {
    fn enqueue(&mut self, node: Node, state: RegisterState) {
        if !self.instructions.contains_key(&node.address) {
            return;
        }
        if let Some(current) = self.states.get_mut(&node) {
            if current.join(&state) {
                self.pending_nodes.insert(node);
            }
        } else {
            self.states.insert(node.clone(), state);
            self.pending_nodes.insert(node);
        }
    }

    fn enqueue_direct_edge(
        &mut self,
        origin: VirtualAddress,
        target: VirtualAddress,
        mut state: RegisterState,
    ) {
        if target.value() <= origin.value() {
            let entry = Node {
                address: target,
                pending: None,
            };
            if let Some(previous) = self.states.get(&entry) {
                widen_back_edge_state(previous, &mut state);
            }
        }
        self.enqueue(
            Node {
                address: target,
                pending: None,
            },
            state,
        );
    }

    fn process(&mut self, node: &Node) {
        let Some(instruction) = self.instructions.get(&node.address) else {
            return;
        };
        let mut state = self
            .states
            .get(node)
            .expect("queued dataflow node has an input state")
            .clone();
        self.record_instruction_input(node.address, &state);
        self.record_memory_target(instruction, &state);
        if let Some(pending) = node.pending.clone() {
            if instruction.flow.has_delay_slot() {
                self.diagnostics.push(Diagnostic::new(
                    "nested_delay_transfer_ignored",
                    Severity::Warning,
                    "dataflow ignored a control transfer inside a delay slot",
                    Some(node.address),
                ));
            }
            apply_write(self.image, instruction, &mut state);
            self.route_pending(pending, state);
            return;
        }
        let pre_transfer = state.clone();
        apply_write(self.image, instruction, &mut state);
        match &instruction.flow {
            Flow::Sequential => self.enqueue(
                Node {
                    address: node.address.wrapping_add(4),
                    pending: None,
                },
                state,
            ),
            Flow::Conditional { target, link } => self.enqueue_delay(
                node.address,
                state,
                PendingTransfer::Conditional {
                    origin: node.address,
                    target: *target,
                    link: *link,
                },
            ),
            Flow::DirectJump { target } => self.enqueue_delay(
                node.address,
                state,
                PendingTransfer::Jump {
                    origin: node.address,
                    target: *target,
                },
            ),
            Flow::DirectCall { target } => self.enqueue_delay(
                node.address,
                state,
                PendingTransfer::Call {
                    origin: node.address,
                    target: *target,
                },
            ),
            Flow::IndirectJump { register } => {
                let targets = if *register == Register::RA {
                    Vec::new()
                } else {
                    self.resolve_indirect(node.address, pre_transfer.get(*register))
                };
                self.enqueue_delay(
                    node.address,
                    state,
                    PendingTransfer::IndirectJump {
                        origin: node.address,
                        targets,
                    },
                );
            }
            Flow::IndirectCall { register, .. } => {
                let targets = self.resolve_indirect(node.address, pre_transfer.get(*register));
                self.enqueue_delay(
                    node.address,
                    state,
                    PendingTransfer::IndirectCall {
                        origin: node.address,
                        targets,
                    },
                );
            }
            Flow::Exception => {}
        }
    }

    fn enqueue_delay(
        &mut self,
        origin: VirtualAddress,
        state: RegisterState,
        pending: PendingTransfer,
    ) {
        self.enqueue(
            Node {
                address: origin.wrapping_add(4),
                pending: Some(pending),
            },
            state,
        );
    }

    fn route_pending(&mut self, pending: PendingTransfer, mut state: RegisterState) {
        self.record_transfer_state(pending.origin(), &state);
        match pending {
            PendingTransfer::Conditional {
                origin,
                target,
                link,
            } => {
                if link {
                    self.enqueue(
                        Node {
                            address: target,
                            pending: None,
                        },
                        state.clone(),
                    );
                    state.kill_after_call();
                } else {
                    self.enqueue_direct_edge(origin, target, state.clone());
                }
                self.enqueue(
                    Node {
                        address: origin.wrapping_add(8),
                        pending: None,
                    },
                    state,
                );
            }
            PendingTransfer::Jump { origin, target } => {
                self.enqueue_direct_edge(origin, target, state);
            }
            PendingTransfer::Call { origin, target } => {
                self.enqueue(
                    Node {
                        address: target,
                        pending: None,
                    },
                    state.clone(),
                );
                state.kill_after_call();
                self.enqueue(
                    Node {
                        address: origin.wrapping_add(8),
                        pending: None,
                    },
                    state,
                );
            }
            PendingTransfer::IndirectCall { origin, targets } => {
                for target in targets {
                    self.enqueue(
                        Node {
                            address: target,
                            pending: None,
                        },
                        state.clone(),
                    );
                }
                state.kill_after_call();
                self.enqueue(
                    Node {
                        address: origin.wrapping_add(8),
                        pending: None,
                    },
                    state,
                );
            }
            PendingTransfer::IndirectJump { targets, .. } => {
                for target in targets {
                    self.enqueue(
                        Node {
                            address: target,
                            pending: None,
                        },
                        state.clone(),
                    );
                }
            }
        }
    }

    fn resolve_indirect(
        &mut self,
        instruction: VirtualAddress,
        value: &AbstractValue,
    ) -> Vec<VirtualAddress> {
        let mut targets = BTreeSet::new();
        for value in &value.constants {
            let raw_target = VirtualAddress::new(*value);
            self.raw_indirect_targets
                .entry(instruction)
                .or_default()
                .insert(raw_target);
            let Some(target) = self.image.execution_address(raw_target) else {
                continue;
            };
            if target.is_word_aligned() && self.annotations.non_executable_region(target).is_none()
            {
                self.indirect_targets
                    .entry(instruction)
                    .or_default()
                    .insert(target);
                targets.insert(target);
            }
        }
        targets.into_iter().collect()
    }

    fn record_instruction_input(&mut self, address: VirtualAddress, state: &RegisterState) {
        match self.instruction_inputs.get_mut(&address) {
            Some(current) => {
                current.join(state);
            }
            None => {
                self.instruction_inputs.insert(address, state.clone());
            }
        }
    }

    fn record_transfer_state(&mut self, instruction: VirtualAddress, state: &RegisterState) {
        match self.transfer_states.get_mut(&instruction) {
            Some(current) => {
                current.join(state);
            }
            None => {
                self.transfer_states.insert(instruction, state.clone());
            }
        }
    }

    fn record_memory_target(&mut self, instruction: &DecodedInstruction, state: &RegisterState) {
        let Some(memory) = instruction.memory else {
            return;
        };
        for base in &state.get(memory.base).constants {
            let target =
                VirtualAddress::new(base.wrapping_add_signed(i32::from(memory.displacement)));
            self.memory_targets
                .entry(instruction.address)
                .or_default()
                .insert(target);
        }
    }
}

fn widen_back_edge_state(previous: &RegisterState, incoming: &mut RegisterState) {
    for (previous, incoming) in previous.values.iter().zip(&mut incoming.values) {
        if previous != incoming {
            *incoming = AbstractValue::widened(previous, incoming);
        }
    }
    incoming.values[Register::ZERO.index()] = AbstractValue::constant(0);
}

fn known_register_values(state: &RegisterState) -> Vec<KnownRegisterValue> {
    state
        .values
        .iter()
        .enumerate()
        .skip(1)
        .filter_map(|(index, value)| {
            value.exact().map(|value| KnownRegisterValue {
                register: Register::new(u8::try_from(index).expect("register index fits in u8")),
                value,
            })
        })
        .collect()
}

fn apply_write(image: &PromImage, instruction: &DecodedInstruction, state: &mut RegisterState) {
    let Some(write) = instruction.register_write else {
        return;
    };
    let value = evaluate_prom_load(image, instruction, state)
        .unwrap_or_else(|| evaluate(write.expression, state));
    state.set(write.destination, value);
}

fn evaluate_prom_load(
    image: &PromImage,
    instruction: &DecodedInstruction,
    state: &RegisterState,
) -> Option<AbstractValue> {
    let memory = instruction.memory?;
    if memory.kind != MemoryAccessKind::Load || memory.data_register.is_none() {
        return None;
    }
    let base = state.get(memory.base);
    if base.saturated {
        return Some(AbstractValue::saturated());
    }
    let mut output = AbstractValue::with_unknown(base.includes_unknown);
    for base in &base.constants {
        let raw_target =
            VirtualAddress::new(base.wrapping_add_signed(i32::from(memory.displacement)));
        if let Some(value) = read_prom_load(image, memory, raw_target) {
            output.insert(value);
        } else {
            output.includes_unknown = true;
        }
    }
    Some(output)
}

fn read_prom_load(
    image: &PromImage,
    memory: crate::mips::MemoryOperand,
    raw_target: VirtualAddress,
) -> Option<u32> {
    let target = image.execution_address(raw_target)?;
    let location = image.resolve_in(IP12_EXECUTION_REGION, target)?;
    let start = location.image_offset.as_usize();
    let bytes = image.canonical().bytes();
    match memory.width {
        MemoryWidth::Byte => {
            let byte = *bytes.get(start)?;
            match memory.load_extension? {
                LoadExtension::Sign => Some(i32::from(i8::from_be_bytes([byte])).cast_unsigned()),
                LoadExtension::Zero => Some(u32::from(byte)),
            }
        }
        MemoryWidth::Halfword if target.value() & 1 == 0 => {
            let halfword = <[u8; 2]>::try_from(bytes.get(start..start.checked_add(2)?)?).ok()?;
            match memory.load_extension? {
                LoadExtension::Sign => {
                    Some(i32::from(i16::from_be_bytes(halfword)).cast_unsigned())
                }
                LoadExtension::Zero => Some(u32::from(u16::from_be_bytes(halfword))),
            }
        }
        MemoryWidth::Word if target.is_word_aligned() => {
            let word = <[u8; 4]>::try_from(bytes.get(start..start.checked_add(4)?)?).ok()?;
            Some(u32::from_be_bytes(word))
        }
        MemoryWidth::Halfword
        | MemoryWidth::Word
        | MemoryWidth::WordLeft
        | MemoryWidth::WordRight => None,
    }
}

fn evaluate(expression: ValueExpression, state: &RegisterState) -> AbstractValue {
    match expression {
        ValueExpression::Unknown => AbstractValue::unknown(),
        ValueExpression::Constant { value } => AbstractValue::constant(value),
        ValueExpression::Copy { source } => state.get(source).clone(),
        ValueExpression::Add {
            left: Register::ZERO,
            right,
        }
        | ValueExpression::Add {
            left: right,
            right: Register::ZERO,
        }
        | ValueExpression::Or {
            left: Register::ZERO,
            right,
        }
        | ValueExpression::Or {
            left: right,
            right: Register::ZERO,
        }
        | ValueExpression::Xor {
            left: Register::ZERO,
            right,
        }
        | ValueExpression::Xor {
            left: right,
            right: Register::ZERO,
        }
        | ValueExpression::Subtract {
            left: right,
            right: Register::ZERO,
        } => state.get(right).clone(),
        ValueExpression::Add { left, right } => binary(state, left, right, u32::wrapping_add),
        ValueExpression::Subtract { left, right } => binary(state, left, right, u32::wrapping_sub),
        ValueExpression::And { left, right } => binary(state, left, right, |a, b| a & b),
        ValueExpression::Or { left, right } => binary(state, left, right, |a, b| a | b),
        ValueExpression::Xor { left, right } => binary(state, left, right, |a, b| a ^ b),
        ValueExpression::Nor { left, right } => binary(state, left, right, |a, b| !(a | b)),
        ValueExpression::SetLessThan {
            left,
            right,
            signed,
        } => compare_registers(state, left, right, signed),
        ValueExpression::AddImmediate { source, immediate } => unary(state, source, |value| {
            value.wrapping_add(immediate.cast_unsigned())
        }),
        ValueExpression::AndImmediate { source, immediate } => {
            and_immediate(state, source, immediate)
        }
        ValueExpression::OrImmediate { source, immediate } => {
            unary(state, source, |value| value | u32::from(immediate))
        }
        ValueExpression::XorImmediate { source, immediate } => {
            unary(state, source, |value| value ^ u32::from(immediate))
        }
        ValueExpression::SetLessThanImmediate {
            source,
            immediate,
            signed,
        } => compare_immediate(state, source, immediate, signed),
        ValueExpression::ShiftLeft { source, amount } => shift_left(state, source, amount),
        ValueExpression::ShiftRightLogical { source, amount } => {
            shift_right_logical(state, source, amount)
        }
        ValueExpression::ShiftRightArithmetic { source, amount } => {
            shift_right_arithmetic(state, source, amount)
        }
        ValueExpression::ShiftLeftVariable { source, amount } => {
            variable_shift(state, source, amount, |value, shift| {
                value.wrapping_shl(shift)
            })
        }
        ValueExpression::ShiftRightLogicalVariable { source, amount } => {
            variable_shift(state, source, amount, |value, shift| {
                value.wrapping_shr(shift)
            })
        }
        ValueExpression::ShiftRightArithmeticVariable { source, amount } => {
            variable_shift(state, source, amount, |value, shift| {
                signed(value).wrapping_shr(shift).cast_unsigned()
            })
        }
    }
}

fn and_immediate(state: &RegisterState, source: Register, immediate: u16) -> AbstractValue {
    let input = state.get(source);
    let mask = u32::from(immediate);
    if (input.includes_unknown || input.saturated)
        && mask.count_ones() <= MAX_OBSERVED_CONSTANTS.ilog2()
    {
        let mut output = AbstractValue::with_unknown(false);
        let mut submask = mask;
        loop {
            output.insert(submask);
            if submask == 0 {
                break;
            }
            submask = submask.wrapping_sub(1) & mask;
        }
        return output;
    }
    unary(state, source, |value| value & mask)
}

fn shift_left(state: &RegisterState, source: Register, amount: u8) -> AbstractValue {
    let input = state.get(source);
    let significant_bits = 32_u32.saturating_sub(u32::from(amount));
    if (input.includes_unknown || input.saturated) && enumerable_bits(significant_bits) {
        return enumerate_bit_values(significant_bits, |value| {
            value.wrapping_shl(u32::from(amount))
        });
    }
    unary(state, source, |value| value.wrapping_shl(u32::from(amount)))
}

fn shift_right_logical(state: &RegisterState, source: Register, amount: u8) -> AbstractValue {
    let input = state.get(source);
    let significant_bits = 32_u32.saturating_sub(u32::from(amount));
    if (input.includes_unknown || input.saturated) && enumerable_bits(significant_bits) {
        return enumerate_bit_values(significant_bits, |value| value);
    }
    unary(state, source, |value| value.wrapping_shr(u32::from(amount)))
}

fn shift_right_arithmetic(state: &RegisterState, source: Register, amount: u8) -> AbstractValue {
    let input = state.get(source);
    let significant_bits = 32_u32.saturating_sub(u32::from(amount));
    if (input.includes_unknown || input.saturated) && enumerable_bits(significant_bits) {
        let sign_bit = 1_u32 << significant_bits.saturating_sub(1);
        let high_mask = u32::MAX.wrapping_shl(significant_bits);
        return enumerate_bit_values(significant_bits, |value| {
            if value & sign_bit == 0 {
                value
            } else {
                value | high_mask
            }
        });
    }
    unary(state, source, |value| {
        signed(value)
            .wrapping_shr(u32::from(amount))
            .cast_unsigned()
    })
}

fn enumerable_bits(bits: u32) -> bool {
    bits != 0 && bits <= MAX_OBSERVED_CONSTANTS.ilog2()
}

fn enumerate_bit_values(bits: u32, operation: impl Fn(u32) -> u32) -> AbstractValue {
    let mut output = AbstractValue::with_unknown(false);
    for value in 0..1_u32.wrapping_shl(bits) {
        output.insert(operation(value));
    }
    output
}

fn unary(state: &RegisterState, source: Register, operation: impl Fn(u32) -> u32) -> AbstractValue {
    let source = state.get(source);
    if source.saturated {
        return AbstractValue::saturated();
    }
    let mut output = AbstractValue::with_unknown(source.includes_unknown);
    for value in &source.constants {
        output.insert(operation(*value));
    }
    output
}

fn binary(
    state: &RegisterState,
    left: Register,
    right: Register,
    operation: impl Fn(u32, u32) -> u32,
) -> AbstractValue {
    let left = state.get(left);
    let right = state.get(right);
    if left.saturated || right.saturated {
        return AbstractValue::saturated();
    }
    let mut output = AbstractValue::with_unknown(left.includes_unknown || right.includes_unknown);
    for left in &left.constants {
        for right in &right.constants {
            output.insert(operation(*left, *right));
        }
    }
    output
}

fn compare_registers(
    state: &RegisterState,
    left: Register,
    right: Register,
    signed_comparison: bool,
) -> AbstractValue {
    binary(state, left, right, |left, right| {
        u32::from(if signed_comparison {
            signed(left) < signed(right)
        } else {
            left < right
        })
    })
}

fn compare_immediate(
    state: &RegisterState,
    source: Register,
    immediate: u32,
    signed_comparison: bool,
) -> AbstractValue {
    unary(state, source, |value| {
        u32::from(if signed_comparison {
            signed(value) < signed(immediate)
        } else {
            value < immediate
        })
    })
}

fn variable_shift(
    state: &RegisterState,
    source: Register,
    amount: Register,
    operation: impl Fn(u32, u32) -> u32,
) -> AbstractValue {
    binary(state, source, amount, |value, amount| {
        operation(value, amount & 31)
    })
}

fn signed(value: u32) -> i32 {
    i32::from_ne_bytes(value.to_ne_bytes())
}

#[cfg(test)]
mod tests {
    use super::{
        AbstractValue, RegisterState, and_immediate, shift_left, shift_right_arithmetic,
        shift_right_logical, widen_back_edge_state,
    };
    use crate::mips::Register;

    #[test]
    fn small_unknown_bitmask_is_enumerated_exactly() {
        let state = RegisterState::unknown();
        let value = and_immediate(&state, Register::new(4), 3);

        assert_eq!(value.constants, [0, 1, 2, 3].into_iter().collect());
        assert!(!value.includes_unknown);
        assert!(!value.saturated);
    }

    #[test]
    fn small_bitmask_recovers_from_saturation() {
        let mut state = RegisterState::unknown();
        state.set(Register::new(4), AbstractValue::saturated());
        let value = and_immediate(&state, Register::new(4), 5);

        assert_eq!(value.constants, [0, 1, 4, 5].into_iter().collect());
        assert!(!value.includes_unknown);
        assert!(!value.saturated);
    }

    #[test]
    fn narrow_fixed_shifts_enumerate_exact_results() {
        let state = RegisterState::unknown();

        let right = shift_right_logical(&state, Register::new(4), 28);
        assert_eq!(right.constants, (0..16).collect());
        assert!(!right.includes_unknown);

        let left = shift_left(&state, Register::new(4), 30);
        assert_eq!(
            left.constants,
            [0, 0x4000_0000, 0x8000_0000, 0xc000_0000]
                .into_iter()
                .collect()
        );
        assert!(!left.includes_unknown);

        let arithmetic = shift_right_arithmetic(&state, Register::new(4), 30);
        assert_eq!(
            arithmetic.constants,
            [0, 1, 0xffff_fffe, 0xffff_ffff].into_iter().collect()
        );
        assert!(!arithmetic.includes_unknown);
    }

    #[test]
    fn back_edge_widens_a_changing_loop_value() {
        let register = Register::new(4);
        let mut previous = RegisterState::unknown();
        previous.set(register, AbstractValue::constant(0x1000));
        let mut incoming = previous.clone();
        incoming.set(register, AbstractValue::constant(0x101c));

        widen_back_edge_state(&previous, &mut incoming);

        assert!(incoming.get(register).saturated);
        assert_eq!(
            incoming.get(register).constants,
            [0x1000, 0x101c].into_iter().collect()
        );
        assert_eq!(incoming.get(Register::ZERO).exact(), Some(0));
    }
}
