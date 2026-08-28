use std::collections::{BTreeMap, BTreeSet};

use crate::address::VirtualAddress;
use crate::analysis::discovery::{DiscoveryResult, normalize_code_target};
use crate::analysis::{AnalysisError, InstructionFacts, KnownRegisterValue};
use crate::diagnostic::{Diagnostic, Severity};
use crate::image::PromImage;
use crate::mips::{DecodedInstruction, Flow, Register, ValueExpression};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AbstractValue {
    Unknown,
    Constant(u32),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RegisterState {
    values: [AbstractValue; 32],
}

impl RegisterState {
    fn unknown() -> Self {
        let mut values = [AbstractValue::Unknown; 32];
        values[Register::ZERO.index()] = AbstractValue::Constant(0);
        Self { values }
    }

    fn get(&self, register: Register) -> AbstractValue {
        self.values[register.index()]
    }

    fn set(&mut self, register: Register, value: AbstractValue) {
        if register != Register::ZERO {
            self.values[register.index()] = value;
        }
    }

    fn join(&mut self, incoming: &Self) -> bool {
        let mut changed = false;
        for (current, new) in self.values.iter_mut().zip(incoming.values) {
            let joined = if *current == new {
                *current
            } else {
                AbstractValue::Unknown
            };
            changed |= joined != *current;
            *current = joined;
        }
        self.values[Register::ZERO.index()] = AbstractValue::Constant(0);
        changed
    }

    fn kill_after_call(&mut self) {
        for index in 1_u8..32 {
            let register = Register::new(index);
            if !(16..=23).contains(&index)
                && !matches!(register, Register::GP | Register::SP | Register::FP)
            {
                self.set(register, AbstractValue::Unknown);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum PendingTransfer {
    Conditional {
        origin: VirtualAddress,
        target: VirtualAddress,
        link: bool,
    },
    Jump {
        target: VirtualAddress,
    },
    Call {
        origin: VirtualAddress,
    },
    IndirectJump {
        target: Option<VirtualAddress>,
    },
    IndirectCall {
        origin: VirtualAddress,
    },
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Node {
    address: VirtualAddress,
    pending: Option<PendingTransfer>,
}

pub(super) struct DataflowResult {
    pub(super) instruction_facts: Vec<InstructionFacts>,
    pub(super) indirect_targets: BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>>,
    pub(super) memory_targets: BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>>,
    pub(super) diagnostics: Vec<Diagnostic>,
}

pub(super) fn propagate(
    image: &PromImage,
    discovered: &DiscoveryResult,
) -> Result<DataflowResult, AnalysisError> {
    let mut engine = Engine {
        image,
        instructions: &discovered.instructions,
        states: BTreeMap::new(),
        pending_nodes: BTreeSet::new(),
        instruction_inputs: BTreeMap::new(),
        indirect_targets: BTreeMap::new(),
        memory_targets: BTreeMap::new(),
        diagnostics: Vec::new(),
        transitions: 0,
        transition_limit: discovered.instructions.len().saturating_mul(256).max(1024),
    };
    for root in &discovered.roots {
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
        engine.process(node);
    }
    let instruction_facts = engine
        .instruction_inputs
        .into_iter()
        .map(|(address, state)| InstructionFacts {
            address,
            constants: state
                .values
                .iter()
                .enumerate()
                .skip(1)
                .filter_map(|(index, value)| match value {
                    AbstractValue::Constant(value) => Some(KnownRegisterValue {
                        register: Register::new(
                            u8::try_from(index).expect("register index fits in u8"),
                        ),
                        value: *value,
                    }),
                    AbstractValue::Unknown => None,
                })
                .collect(),
        })
        .collect();
    Ok(DataflowResult {
        instruction_facts,
        indirect_targets: engine.indirect_targets,
        memory_targets: engine.memory_targets,
        diagnostics: engine.diagnostics,
    })
}

struct Engine<'a> {
    image: &'a PromImage,
    instructions: &'a BTreeMap<VirtualAddress, DecodedInstruction>,
    states: BTreeMap<Node, RegisterState>,
    pending_nodes: BTreeSet<Node>,
    instruction_inputs: BTreeMap<VirtualAddress, RegisterState>,
    indirect_targets: BTreeMap<VirtualAddress, BTreeSet<VirtualAddress>>,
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
            self.states.insert(node, state);
            self.pending_nodes.insert(node);
        }
    }

    fn process(&mut self, node: Node) {
        let Some(instruction) = self.instructions.get(&node.address) else {
            return;
        };
        let mut state = self
            .states
            .get(&node)
            .expect("queued dataflow node has an input state")
            .clone();
        self.record_instruction_input(node.address, &state);
        self.record_memory_target(instruction, &state);
        if let Some(pending) = node.pending {
            if instruction.flow.has_delay_slot() {
                self.diagnostics.push(Diagnostic::new(
                    "nested_delay_transfer_ignored",
                    Severity::Warning,
                    "dataflow ignored a control transfer inside a delay slot",
                    Some(node.address),
                ));
            }
            apply_write(instruction, &mut state);
            self.route_pending(pending, state);
            return;
        }
        let pre_transfer = state.clone();
        apply_write(instruction, &mut state);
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
                PendingTransfer::Jump { target: *target },
            ),
            Flow::DirectCall { .. } => self.enqueue_delay(
                node.address,
                state,
                PendingTransfer::Call {
                    origin: node.address,
                },
            ),
            Flow::IndirectJump { register } => {
                let target = self.resolve_indirect(node.address, pre_transfer.get(*register));
                self.enqueue_delay(
                    node.address,
                    state,
                    PendingTransfer::IndirectJump { target },
                );
            }
            Flow::IndirectCall { register, .. } => {
                self.resolve_indirect(node.address, pre_transfer.get(*register));
                self.enqueue_delay(
                    node.address,
                    state,
                    PendingTransfer::IndirectCall {
                        origin: node.address,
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
        match pending {
            PendingTransfer::Conditional {
                origin,
                target,
                link,
            } => {
                if link {
                    state.kill_after_call();
                } else {
                    self.enqueue(
                        Node {
                            address: target,
                            pending: None,
                        },
                        state.clone(),
                    );
                }
                self.enqueue(
                    Node {
                        address: origin.wrapping_add(8),
                        pending: None,
                    },
                    state,
                );
            }
            PendingTransfer::Jump { target } => self.enqueue(
                Node {
                    address: target,
                    pending: None,
                },
                state,
            ),
            PendingTransfer::Call { origin } | PendingTransfer::IndirectCall { origin } => {
                state.kill_after_call();
                self.enqueue(
                    Node {
                        address: origin.wrapping_add(8),
                        pending: None,
                    },
                    state,
                );
            }
            PendingTransfer::IndirectJump { target } => {
                if let Some(target) = target {
                    self.enqueue(
                        Node {
                            address: target,
                            pending: None,
                        },
                        state,
                    );
                }
            }
        }
    }

    fn resolve_indirect(
        &mut self,
        instruction: VirtualAddress,
        value: AbstractValue,
    ) -> Option<VirtualAddress> {
        let AbstractValue::Constant(value) = value else {
            return None;
        };
        let raw_target = VirtualAddress::new(value);
        let target = normalize_code_target(self.image, raw_target)?;
        if target.is_word_aligned() {
            self.indirect_targets
                .entry(instruction)
                .or_default()
                .insert(target);
            Some(target)
        } else {
            None
        }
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

    fn record_memory_target(&mut self, instruction: &DecodedInstruction, state: &RegisterState) {
        let Some(memory) = instruction.memory else {
            return;
        };
        let AbstractValue::Constant(base) = state.get(memory.base) else {
            return;
        };
        let target = VirtualAddress::new(base.wrapping_add_signed(i32::from(memory.displacement)));
        self.memory_targets
            .entry(instruction.address)
            .or_default()
            .insert(target);
    }
}

fn apply_write(instruction: &DecodedInstruction, state: &mut RegisterState) {
    let Some(write) = instruction.register_write else {
        return;
    };
    let value = evaluate(write.expression, state);
    state.set(write.destination, value);
}

fn evaluate(expression: ValueExpression, state: &RegisterState) -> AbstractValue {
    match expression {
        ValueExpression::Unknown => AbstractValue::Unknown,
        ValueExpression::Constant { value } => AbstractValue::Constant(value),
        ValueExpression::Copy { source } => state.get(source),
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
            unary(state, source, |value| value & u32::from(immediate))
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
        ValueExpression::ShiftLeft { source, amount } => {
            unary(state, source, |value| value.wrapping_shl(u32::from(amount)))
        }
        ValueExpression::ShiftRightLogical { source, amount } => {
            unary(state, source, |value| value.wrapping_shr(u32::from(amount)))
        }
        ValueExpression::ShiftRightArithmetic { source, amount } => unary(state, source, |value| {
            signed(value)
                .wrapping_shr(u32::from(amount))
                .cast_unsigned()
        }),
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

fn unary(
    state: &RegisterState,
    source: Register,
    operation: impl FnOnce(u32) -> u32,
) -> AbstractValue {
    match state.get(source) {
        AbstractValue::Constant(value) => AbstractValue::Constant(operation(value)),
        AbstractValue::Unknown => AbstractValue::Unknown,
    }
}

fn binary(
    state: &RegisterState,
    left: Register,
    right: Register,
    operation: impl FnOnce(u32, u32) -> u32,
) -> AbstractValue {
    match (state.get(left), state.get(right)) {
        (AbstractValue::Constant(left), AbstractValue::Constant(right)) => {
            AbstractValue::Constant(operation(left, right))
        }
        _ => AbstractValue::Unknown,
    }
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
    operation: impl FnOnce(u32, u32) -> u32,
) -> AbstractValue {
    binary(state, source, amount, |value, amount| {
        operation(value, amount & 31)
    })
}

fn signed(value: u32) -> i32 {
    i32::from_ne_bytes(value.to_ne_bytes())
}
