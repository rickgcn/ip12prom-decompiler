//! Bit-level MIPS-I instruction decoding and semantic facts.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::address::VirtualAddress;

/// One of the 32 MIPS general-purpose registers.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Register(u8);

impl Register {
    /// The hard-wired zero register.
    pub const ZERO: Self = Self(0);
    /// The assembler temporary register.
    pub const AT: Self = Self(1);
    /// The first return-value register.
    pub const V0: Self = Self(2);
    /// The second return-value register.
    pub const V1: Self = Self(3);
    /// The first argument register.
    pub const A0: Self = Self(4);
    /// The second argument register.
    pub const A1: Self = Self(5);
    /// The third argument register.
    pub const A2: Self = Self(6);
    /// The fourth argument register.
    pub const A3: Self = Self(7);
    /// The global-pointer register.
    pub const GP: Self = Self(28);
    /// The stack-pointer register.
    pub const SP: Self = Self(29);
    /// The frame-pointer register.
    pub const FP: Self = Self(30);
    /// The return-address register.
    pub const RA: Self = Self(31);

    /// Creates a register from its five-bit instruction field.
    ///
    /// # Panics
    ///
    /// Debug builds assert that `index` is less than 32.
    #[must_use]
    pub const fn new(index: u8) -> Self {
        debug_assert!(index < 32);
        Self(index)
    }

    /// Returns the register-file index.
    #[must_use]
    pub const fn index(self) -> usize {
        self.0 as usize
    }

    /// Returns the canonical GNU assembler name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        const NAMES: [&str; 32] = [
            "$zero", "$at", "$v0", "$v1", "$a0", "$a1", "$a2", "$a3", "$t0", "$t1", "$t2", "$t3",
            "$t4", "$t5", "$t6", "$t7", "$s0", "$s1", "$s2", "$s3", "$s4", "$s5", "$s6", "$s7",
            "$t8", "$t9", "$k0", "$k1", "$gp", "$sp", "$s8", "$ra",
        ];
        NAMES[self.index()]
    }
}

impl fmt::Display for Register {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// Broad instruction category used in deterministic reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstructionClass {
    /// Canonical all-zero no-op.
    Nop,
    /// Integer arithmetic.
    Arithmetic,
    /// Integer bitwise operation.
    Logic,
    /// Integer shift.
    Shift,
    /// Integer comparison.
    Compare,
    /// Conditional control transfer.
    Branch,
    /// Unconditional jump or call.
    Jump,
    /// Memory load.
    Load,
    /// Memory store.
    Store,
    /// Coprocessor operation.
    Coprocessor,
    /// Exception or privileged operation.
    System,
    /// Reserved or malformed encoding.
    Invalid,
}

/// Control-flow behavior of an instruction.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Flow {
    /// Normal execution continues at the next word.
    Sequential,
    /// A conditional branch with a delay slot.
    Conditional {
        /// Taken target.
        target: VirtualAddress,
        /// Whether the branch has link semantics.
        link: bool,
    },
    /// An unconditional direct jump with a delay slot.
    DirectJump {
        /// Jump target.
        target: VirtualAddress,
    },
    /// A direct call with a delay slot.
    DirectCall {
        /// Callee entry.
        target: VirtualAddress,
    },
    /// A register-indirect jump with a delay slot.
    IndirectJump {
        /// Register containing the target.
        register: Register,
    },
    /// A register-indirect call with a delay slot.
    IndirectCall {
        /// Register containing the target.
        register: Register,
        /// Register receiving the return address.
        link_register: Register,
    },
    /// An exception transfer without an architectural delay slot.
    Exception,
}

impl Flow {
    /// Reports whether the instruction architecturally executes a delay slot.
    #[must_use]
    pub const fn has_delay_slot(&self) -> bool {
        matches!(
            self,
            Self::Conditional { .. }
                | Self::DirectJump { .. }
                | Self::DirectCall { .. }
                | Self::IndirectJump { .. }
                | Self::IndirectCall { .. }
        )
    }

    /// Reports whether the transfer has call semantics.
    #[must_use]
    pub const fn is_call(&self) -> bool {
        matches!(self, Self::DirectCall { .. } | Self::IndirectCall { .. })
    }

    /// Returns a statically encoded target, when one exists.
    #[must_use]
    pub const fn direct_target(&self) -> Option<VirtualAddress> {
        match self {
            Self::Conditional { target, .. }
            | Self::DirectJump { target }
            | Self::DirectCall { target } => Some(*target),
            Self::Sequential
            | Self::IndirectJump { .. }
            | Self::IndirectCall { .. }
            | Self::Exception => None,
        }
    }
}

/// Direction of a memory reference.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryAccessKind {
    /// Read from memory.
    Load,
    /// Write to memory.
    Store,
}

/// Width or merge behavior of a memory reference.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryWidth {
    /// One byte.
    Byte,
    /// Two bytes.
    Halfword,
    /// Four bytes.
    Word,
    /// Unaligned left-side word merge.
    WordLeft,
    /// Unaligned right-side word merge.
    WordRight,
}

/// Extension applied when a byte or halfword is loaded into a GPR.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoadExtension {
    /// Replicate the source sign bit into the upper result bits.
    Sign,
    /// Clear the upper result bits.
    Zero,
}

/// Base-plus-displacement memory operand.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MemoryOperand {
    /// Access direction.
    pub kind: MemoryAccessKind,
    /// Access width or merge behavior.
    pub width: MemoryWidth,
    /// Base general-purpose register.
    pub base: Register,
    /// General-purpose register loaded or stored, when the operation uses one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_register: Option<Register>,
    /// Byte or halfword extension for a GPR load.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load_extension: Option<LoadExtension>,
    /// Sign-extended displacement before address addition.
    pub displacement: i16,
}

/// Operation used to derive a written general-purpose register value.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ValueExpression {
    /// The instruction destroys any previously known value.
    Unknown,
    /// A fixed constant.
    Constant {
        /// Constant value.
        value: u32,
    },
    /// A direct register copy.
    Copy {
        /// Source register.
        source: Register,
    },
    /// Addition of two register values.
    Add {
        /// Left input.
        left: Register,
        /// Right input.
        right: Register,
    },
    /// Subtraction of two register values.
    Subtract {
        /// Left input.
        left: Register,
        /// Right input.
        right: Register,
    },
    /// Bitwise conjunction of two register values.
    And {
        /// Left input.
        left: Register,
        /// Right input.
        right: Register,
    },
    /// Bitwise disjunction of two register values.
    Or {
        /// Left input.
        left: Register,
        /// Right input.
        right: Register,
    },
    /// Bitwise exclusive disjunction of two register values.
    Xor {
        /// Left input.
        left: Register,
        /// Right input.
        right: Register,
    },
    /// Bitwise negated disjunction of two register values.
    Nor {
        /// Left input.
        left: Register,
        /// Right input.
        right: Register,
    },
    /// Comparison of two register values.
    SetLessThan {
        /// Left input.
        left: Register,
        /// Right input.
        right: Register,
        /// Whether inputs are interpreted as signed integers.
        signed: bool,
    },
    /// Addition of a sign-extended immediate.
    AddImmediate {
        /// Register input.
        source: Register,
        /// Signed immediate.
        immediate: i32,
    },
    /// Conjunction with a zero-extended immediate.
    AndImmediate {
        /// Register input.
        source: Register,
        /// Zero-extended immediate.
        immediate: u16,
    },
    /// Disjunction with a zero-extended immediate.
    OrImmediate {
        /// Register input.
        source: Register,
        /// Zero-extended immediate.
        immediate: u16,
    },
    /// Exclusive disjunction with a zero-extended immediate.
    XorImmediate {
        /// Register input.
        source: Register,
        /// Zero-extended immediate.
        immediate: u16,
    },
    /// Comparison with a sign-extended immediate.
    SetLessThanImmediate {
        /// Register input.
        source: Register,
        /// Sign-extended immediate represented as raw bits.
        immediate: u32,
        /// Whether operands are interpreted as signed integers.
        signed: bool,
    },
    /// Logical left shift by a fixed amount.
    ShiftLeft {
        /// Register input.
        source: Register,
        /// Shift amount.
        amount: u8,
    },
    /// Logical right shift by a fixed amount.
    ShiftRightLogical {
        /// Register input.
        source: Register,
        /// Shift amount.
        amount: u8,
    },
    /// Arithmetic right shift by a fixed amount.
    ShiftRightArithmetic {
        /// Register input.
        source: Register,
        /// Shift amount.
        amount: u8,
    },
    /// Variable logical left shift.
    ShiftLeftVariable {
        /// Register input.
        source: Register,
        /// Register providing the low five shift bits.
        amount: Register,
    },
    /// Variable logical right shift.
    ShiftRightLogicalVariable {
        /// Register input.
        source: Register,
        /// Register providing the low five shift bits.
        amount: Register,
    },
    /// Variable arithmetic right shift.
    ShiftRightArithmeticVariable {
        /// Register input.
        source: Register,
        /// Register providing the low five shift bits.
        amount: Register,
    },
}

/// A general-purpose register write performed by an instruction.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegisterWrite {
    /// Destination register.
    pub destination: Register,
    /// Expression defining the new value.
    pub expression: ValueExpression,
}

/// A decoded MIPS-I instruction and the semantic facts required by analysis.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DecodedInstruction {
    /// Instruction address.
    pub address: VirtualAddress,
    /// Original big-endian instruction word.
    pub word: u32,
    /// Canonical instruction mnemonic.
    pub mnemonic: String,
    /// Canonical textual operands.
    pub operands: String,
    /// Broad instruction category.
    pub class: InstructionClass,
    /// Control-flow behavior.
    pub flow: Flow,
    /// Optional memory operand.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<MemoryOperand>,
    /// Optional general-purpose register write.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub register_write: Option<RegisterWrite>,
    /// General-purpose registers read before any write.
    pub register_reads: Vec<Register>,
}

impl DecodedInstruction {
    /// Reports whether the instruction encoding is valid MIPS-I.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        !matches!(self.class, InstructionClass::Invalid)
    }

    /// Returns one display string without changing semantic operands.
    #[must_use]
    pub fn display(&self) -> String {
        if self.operands.is_empty() {
            self.mnemonic.clone()
        } else {
            format!("{} {}", self.mnemonic, self.operands)
        }
    }

    /// Returns canonical GNU assembler text for encodings whose textual form
    /// is one instruction and preserves every represented field.
    ///
    /// Coprocessor payloads and invalid encodings return `None` so callers can
    /// retain their exact word bits with a data directive.
    #[must_use]
    pub fn lossless_assembly(&self) -> Option<String> {
        let safe = matches!(
            self.mnemonic.as_str(),
            "nop"
                | "sll"
                | "srl"
                | "sra"
                | "sllv"
                | "srlv"
                | "srav"
                | "jr"
                | "jalr"
                | "mfhi"
                | "mthi"
                | "mflo"
                | "mtlo"
                | "mult"
                | "multu"
                | "div"
                | "divu"
                | "add"
                | "addu"
                | "sub"
                | "subu"
                | "and"
                | "or"
                | "xor"
                | "nor"
                | "slt"
                | "sltu"
                | "bltz"
                | "bgez"
                | "bltzal"
                | "bgezal"
                | "j"
                | "jal"
                | "beq"
                | "bne"
                | "blez"
                | "bgtz"
                | "addi"
                | "addiu"
                | "slti"
                | "sltiu"
                | "andi"
                | "ori"
                | "xori"
                | "lui"
                | "rfe"
                | "lb"
                | "lh"
                | "lwl"
                | "lw"
                | "lbu"
                | "lhu"
                | "lwr"
                | "sb"
                | "sh"
                | "swl"
                | "sw"
                | "swr"
        );
        let safe_exception =
            matches!(self.mnemonic.as_str(), "syscall" | "break") && self.operands.is_empty();
        (safe || safe_exception).then(|| self.display())
    }
}

/// Decodes one big-endian MIPS-I instruction word.
#[must_use]
pub fn decode(address: VirtualAddress, word: u32) -> DecodedInstruction {
    let fields = Fields::new(word);
    match fields.opcode {
        0 => decode_special(address, word, fields),
        1 => decode_regimm(address, word, fields),
        2 => direct_jump(address, word, false),
        3 => direct_jump(address, word, true),
        4 => branch(address, word, fields, "beq", false, true),
        5 => branch(address, word, fields, "bne", false, true),
        6 if fields.rt == Register::ZERO => branch(address, word, fields, "blez", false, false),
        7 if fields.rt == Register::ZERO => branch(address, word, fields, "bgtz", false, false),
        8 => immediate_arithmetic(address, word, fields, "addi"),
        9 => immediate_arithmetic(address, word, fields, "addiu"),
        10 => immediate_compare(address, word, fields, "slti", true),
        11 => immediate_compare(address, word, fields, "sltiu", false),
        12 => immediate_logic(address, word, fields, "andi"),
        13 => immediate_logic(address, word, fields, "ori"),
        14 => immediate_logic(address, word, fields, "xori"),
        15 if fields.rs == Register::ZERO => load_upper(address, word, fields),
        16..=19 => decode_coprocessor(address, word, fields),
        32..=46 => decode_gpr_memory(address, word, fields),
        48..=51 => coprocessor_memory(address, word, fields, true),
        56..=59 => coprocessor_memory(address, word, fields, false),
        _ => invalid(address, word),
    }
}

fn decode_gpr_memory(address: VirtualAddress, word: u32, fields: Fields) -> DecodedInstruction {
    let properties = match fields.opcode {
        32 => ("lb", MemoryAccessKind::Load, MemoryWidth::Byte, true),
        33 => ("lh", MemoryAccessKind::Load, MemoryWidth::Halfword, true),
        34 => ("lwl", MemoryAccessKind::Load, MemoryWidth::WordLeft, true),
        35 => ("lw", MemoryAccessKind::Load, MemoryWidth::Word, true),
        36 => ("lbu", MemoryAccessKind::Load, MemoryWidth::Byte, true),
        37 => ("lhu", MemoryAccessKind::Load, MemoryWidth::Halfword, true),
        38 => ("lwr", MemoryAccessKind::Load, MemoryWidth::WordRight, true),
        40 => ("sb", MemoryAccessKind::Store, MemoryWidth::Byte, false),
        41 => ("sh", MemoryAccessKind::Store, MemoryWidth::Halfword, false),
        42 => ("swl", MemoryAccessKind::Store, MemoryWidth::WordLeft, false),
        43 => ("sw", MemoryAccessKind::Store, MemoryWidth::Word, false),
        46 => (
            "swr",
            MemoryAccessKind::Store,
            MemoryWidth::WordRight,
            false,
        ),
        _ => return invalid(address, word),
    };
    memory(
        address,
        word,
        fields,
        properties.0,
        MemorySemantics {
            kind: properties.1,
            width: properties.2,
            data_register: Some(fields.rt),
            load_extension: match fields.opcode {
                32 | 33 => Some(LoadExtension::Sign),
                36 | 37 => Some(LoadExtension::Zero),
                _ => None,
            },
            writes_gpr: properties.3,
        },
    )
}

#[derive(Clone, Copy)]
struct Fields {
    opcode: u8,
    rs: Register,
    rt: Register,
    rd: Register,
    shift: u8,
    function: u8,
    immediate: u16,
}

impl Fields {
    fn new(word: u32) -> Self {
        Self {
            opcode: field_u8(word, 26, 0x3f),
            rs: Register::new(field_u8(word, 21, 0x1f)),
            rt: Register::new(field_u8(word, 16, 0x1f)),
            rd: Register::new(field_u8(word, 11, 0x1f)),
            shift: field_u8(word, 6, 0x1f),
            function: field_u8(word, 0, 0x3f),
            immediate: field_u16(word, 0, 0xffff),
        }
    }
}

fn field_u8(word: u32, shift: u8, mask: u32) -> u8 {
    u8::try_from((word >> shift) & mask).expect("masked instruction field fits in u8")
}

fn field_u16(word: u32, shift: u8, mask: u32) -> u16 {
    u16::try_from((word >> shift) & mask).expect("masked instruction field fits in u16")
}

fn decode_special(address: VirtualAddress, word: u32, fields: Fields) -> DecodedInstruction {
    if word == 0 {
        return instruction(address, word, "nop", "", InstructionClass::Nop);
    }
    match fields.function {
        0 if fields.rs == Register::ZERO => fixed_shift(address, word, fields, "sll"),
        2 if fields.rs == Register::ZERO => fixed_shift(address, word, fields, "srl"),
        3 if fields.rs == Register::ZERO => fixed_shift(address, word, fields, "sra"),
        4 if fields.shift == 0 => variable_shift(address, word, fields, "sllv"),
        6 if fields.shift == 0 => variable_shift(address, word, fields, "srlv"),
        7 if fields.shift == 0 => variable_shift(address, word, fields, "srav"),
        8 if fields.rt == Register::ZERO && fields.rd == Register::ZERO && fields.shift == 0 => {
            let mut decoded = instruction(
                address,
                word,
                "jr",
                fields.rs.to_string(),
                InstructionClass::Jump,
            );
            decoded.flow = Flow::IndirectJump {
                register: fields.rs,
            };
            decoded.register_reads.push(fields.rs);
            decoded
        }
        9 if fields.rt == Register::ZERO && fields.shift == 0 => {
            let mut decoded = instruction(
                address,
                word,
                "jalr",
                format!("{}, {}", fields.rd, fields.rs),
                InstructionClass::Jump,
            );
            decoded.flow = Flow::IndirectCall {
                register: fields.rs,
                link_register: fields.rd,
            };
            decoded.register_reads.push(fields.rs);
            decoded.register_write = Some(RegisterWrite {
                destination: fields.rd,
                expression: ValueExpression::Constant {
                    value: address.wrapping_add(8).value(),
                },
            });
            decoded
        }
        12 => exception_instruction(address, word, "syscall", word >> 6),
        13 => exception_instruction(address, word, "break", word >> 6),
        16 if fields.rs == Register::ZERO && fields.rt == Register::ZERO && fields.shift == 0 => {
            unknown_write(address, word, "mfhi", fields.rd)
        }
        17 if fields.rt == Register::ZERO && fields.rd == Register::ZERO && fields.shift == 0 => {
            read_only(address, word, "mthi", fields.rs.to_string(), &[fields.rs])
        }
        18 if fields.rs == Register::ZERO && fields.rt == Register::ZERO && fields.shift == 0 => {
            unknown_write(address, word, "mflo", fields.rd)
        }
        19 if fields.rt == Register::ZERO && fields.rd == Register::ZERO && fields.shift == 0 => {
            read_only(address, word, "mtlo", fields.rs.to_string(), &[fields.rs])
        }
        24..=27 if fields.rd == Register::ZERO && fields.shift == 0 => {
            let mnemonic = match fields.function {
                24 => "mult",
                25 => "multu",
                26 => "div",
                _ => "divu",
            };
            read_only(
                address,
                word,
                mnemonic,
                format!("{}, {}", fields.rs, fields.rt),
                &[fields.rs, fields.rt],
            )
        }
        32..=39 | 42 | 43 if fields.shift == 0 => integer_register(address, word, fields),
        _ => invalid(address, word),
    }
}

fn fixed_shift(
    address: VirtualAddress,
    word: u32,
    fields: Fields,
    mnemonic: &'static str,
) -> DecodedInstruction {
    let mut decoded = instruction(
        address,
        word,
        mnemonic,
        format!("{}, {}, {}", fields.rd, fields.rt, fields.shift),
        InstructionClass::Shift,
    );
    let expression = match mnemonic {
        "sll" => ValueExpression::ShiftLeft {
            source: fields.rt,
            amount: fields.shift,
        },
        "srl" => ValueExpression::ShiftRightLogical {
            source: fields.rt,
            amount: fields.shift,
        },
        _ => ValueExpression::ShiftRightArithmetic {
            source: fields.rt,
            amount: fields.shift,
        },
    };
    decoded.register_reads.push(fields.rt);
    decoded.register_write = Some(RegisterWrite {
        destination: fields.rd,
        expression,
    });
    decoded
}

fn variable_shift(
    address: VirtualAddress,
    word: u32,
    fields: Fields,
    mnemonic: &'static str,
) -> DecodedInstruction {
    let mut decoded = instruction(
        address,
        word,
        mnemonic,
        format!("{}, {}, {}", fields.rd, fields.rt, fields.rs),
        InstructionClass::Shift,
    );
    let expression = match mnemonic {
        "sllv" => ValueExpression::ShiftLeftVariable {
            source: fields.rt,
            amount: fields.rs,
        },
        "srlv" => ValueExpression::ShiftRightLogicalVariable {
            source: fields.rt,
            amount: fields.rs,
        },
        _ => ValueExpression::ShiftRightArithmeticVariable {
            source: fields.rt,
            amount: fields.rs,
        },
    };
    decoded.register_reads.extend([fields.rt, fields.rs]);
    decoded.register_write = Some(RegisterWrite {
        destination: fields.rd,
        expression,
    });
    decoded
}

fn integer_register(address: VirtualAddress, word: u32, fields: Fields) -> DecodedInstruction {
    let (mnemonic, class, expression) = match fields.function {
        32 => (
            "add",
            InstructionClass::Arithmetic,
            ValueExpression::Add {
                left: fields.rs,
                right: fields.rt,
            },
        ),
        33 => (
            "addu",
            InstructionClass::Arithmetic,
            ValueExpression::Add {
                left: fields.rs,
                right: fields.rt,
            },
        ),
        34 => (
            "sub",
            InstructionClass::Arithmetic,
            ValueExpression::Subtract {
                left: fields.rs,
                right: fields.rt,
            },
        ),
        35 => (
            "subu",
            InstructionClass::Arithmetic,
            ValueExpression::Subtract {
                left: fields.rs,
                right: fields.rt,
            },
        ),
        36 => (
            "and",
            InstructionClass::Logic,
            ValueExpression::And {
                left: fields.rs,
                right: fields.rt,
            },
        ),
        37 => (
            "or",
            InstructionClass::Logic,
            ValueExpression::Or {
                left: fields.rs,
                right: fields.rt,
            },
        ),
        38 => (
            "xor",
            InstructionClass::Logic,
            ValueExpression::Xor {
                left: fields.rs,
                right: fields.rt,
            },
        ),
        39 => (
            "nor",
            InstructionClass::Logic,
            ValueExpression::Nor {
                left: fields.rs,
                right: fields.rt,
            },
        ),
        42 => (
            "slt",
            InstructionClass::Compare,
            ValueExpression::SetLessThan {
                left: fields.rs,
                right: fields.rt,
                signed: true,
            },
        ),
        43 => (
            "sltu",
            InstructionClass::Compare,
            ValueExpression::SetLessThan {
                left: fields.rs,
                right: fields.rt,
                signed: false,
            },
        ),
        _ => return invalid(address, word),
    };
    let mut decoded = instruction(
        address,
        word,
        mnemonic,
        format!("{}, {}, {}", fields.rd, fields.rs, fields.rt),
        class,
    );
    decoded.register_reads.extend([fields.rs, fields.rt]);
    decoded.register_write = Some(RegisterWrite {
        destination: fields.rd,
        expression,
    });
    decoded
}

fn decode_regimm(address: VirtualAddress, word: u32, fields: Fields) -> DecodedInstruction {
    let (mnemonic, link) = match fields.rt.0 {
        0 => ("bltz", false),
        1 => ("bgez", false),
        16 => ("bltzal", true),
        17 => ("bgezal", true),
        _ => return invalid(address, word),
    };
    branch(address, word, fields, mnemonic, link, false)
}

fn branch(
    address: VirtualAddress,
    word: u32,
    fields: Fields,
    mnemonic: &'static str,
    link: bool,
    include_rt: bool,
) -> DecodedInstruction {
    let target = branch_target(address, fields.immediate);
    let operands = if include_rt {
        format!("{}, {}, {target}", fields.rs, fields.rt)
    } else {
        format!("{}, {target}", fields.rs)
    };
    let mut decoded = instruction(address, word, mnemonic, operands, InstructionClass::Branch);
    decoded.flow = if mnemonic == "beq" && fields.rs == fields.rt && !link {
        Flow::DirectJump { target }
    } else {
        Flow::Conditional { target, link }
    };
    decoded.register_reads.push(fields.rs);
    if include_rt {
        decoded.register_reads.push(fields.rt);
    }
    if link {
        decoded.register_write = Some(RegisterWrite {
            destination: Register::RA,
            expression: ValueExpression::Unknown,
        });
    }
    decoded
}

fn direct_jump(address: VirtualAddress, word: u32, link: bool) -> DecodedInstruction {
    let target = VirtualAddress::new(
        (address.wrapping_add(4).value() & 0xf000_0000) | ((word & 0x03ff_ffff) << 2),
    );
    let mut decoded = instruction(
        address,
        word,
        if link { "jal" } else { "j" },
        target.to_string(),
        InstructionClass::Jump,
    );
    if link {
        decoded.flow = Flow::DirectCall { target };
        decoded.register_write = Some(RegisterWrite {
            destination: Register::RA,
            expression: ValueExpression::Constant {
                value: address.wrapping_add(8).value(),
            },
        });
    } else {
        decoded.flow = Flow::DirectJump { target };
    }
    decoded
}

fn immediate_arithmetic(
    address: VirtualAddress,
    word: u32,
    fields: Fields,
    mnemonic: &'static str,
) -> DecodedInstruction {
    let immediate = sign_extend_16(fields.immediate);
    let mut decoded = instruction(
        address,
        word,
        mnemonic,
        format!("{}, {}, {immediate}", fields.rt, fields.rs),
        InstructionClass::Arithmetic,
    );
    decoded.register_reads.push(fields.rs);
    decoded.register_write = Some(RegisterWrite {
        destination: fields.rt,
        expression: ValueExpression::AddImmediate {
            source: fields.rs,
            immediate,
        },
    });
    decoded
}

fn immediate_compare(
    address: VirtualAddress,
    word: u32,
    fields: Fields,
    mnemonic: &'static str,
    signed: bool,
) -> DecodedInstruction {
    let immediate = sign_extend_16(fields.immediate).cast_unsigned();
    let mut decoded = instruction(
        address,
        word,
        mnemonic,
        format!(
            "{}, {}, {}",
            fields.rt,
            fields.rs,
            sign_extend_16(fields.immediate)
        ),
        InstructionClass::Compare,
    );
    decoded.register_reads.push(fields.rs);
    decoded.register_write = Some(RegisterWrite {
        destination: fields.rt,
        expression: ValueExpression::SetLessThanImmediate {
            source: fields.rs,
            immediate,
            signed,
        },
    });
    decoded
}

fn immediate_logic(
    address: VirtualAddress,
    word: u32,
    fields: Fields,
    mnemonic: &'static str,
) -> DecodedInstruction {
    let mut decoded = instruction(
        address,
        word,
        mnemonic,
        format!("{}, {}, 0x{:04x}", fields.rt, fields.rs, fields.immediate),
        InstructionClass::Logic,
    );
    decoded.register_reads.push(fields.rs);
    let expression = match mnemonic {
        "andi" => ValueExpression::AndImmediate {
            source: fields.rs,
            immediate: fields.immediate,
        },
        "ori" => ValueExpression::OrImmediate {
            source: fields.rs,
            immediate: fields.immediate,
        },
        _ => ValueExpression::XorImmediate {
            source: fields.rs,
            immediate: fields.immediate,
        },
    };
    decoded.register_write = Some(RegisterWrite {
        destination: fields.rt,
        expression,
    });
    decoded
}

fn load_upper(address: VirtualAddress, word: u32, fields: Fields) -> DecodedInstruction {
    let mut decoded = instruction(
        address,
        word,
        "lui",
        format!("{}, 0x{:04x}", fields.rt, fields.immediate),
        InstructionClass::Arithmetic,
    );
    decoded.register_write = Some(RegisterWrite {
        destination: fields.rt,
        expression: ValueExpression::Constant {
            value: u32::from(fields.immediate) << 16,
        },
    });
    decoded
}

fn memory(
    address: VirtualAddress,
    word: u32,
    fields: Fields,
    mnemonic: impl Into<String>,
    semantics: MemorySemantics,
) -> DecodedInstruction {
    let mnemonic = mnemonic.into();
    let displacement = i16::from_ne_bytes(fields.immediate.to_ne_bytes());
    let mut decoded = instruction(
        address,
        word,
        mnemonic,
        format!("{}, {}({})", fields.rt, displacement, fields.rs),
        if matches!(semantics.kind, MemoryAccessKind::Load) {
            InstructionClass::Load
        } else {
            InstructionClass::Store
        },
    );
    decoded.memory = Some(MemoryOperand {
        kind: semantics.kind,
        width: semantics.width,
        base: fields.rs,
        data_register: semantics.data_register,
        load_extension: semantics.load_extension,
        displacement,
    });
    decoded.register_reads.push(fields.rs);
    if matches!(semantics.kind, MemoryAccessKind::Store) {
        decoded.register_reads.push(fields.rt);
    }
    if semantics.writes_gpr {
        decoded.register_write = Some(RegisterWrite {
            destination: fields.rt,
            expression: ValueExpression::Unknown,
        });
    }
    decoded
}

#[derive(Clone, Copy)]
struct MemorySemantics {
    kind: MemoryAccessKind,
    width: MemoryWidth,
    data_register: Option<Register>,
    load_extension: Option<LoadExtension>,
    writes_gpr: bool,
}

fn decode_coprocessor(address: VirtualAddress, word: u32, fields: Fields) -> DecodedInstruction {
    let coprocessor = fields.opcode - 16;
    let rs = fields.rs.0;
    let cop_register = fields.rd.0;
    match rs {
        0 | 2 => {
            let mnemonic = if rs == 0 { "mfc" } else { "cfc" };
            let mut decoded = instruction(
                address,
                word,
                format!("{mnemonic}{coprocessor}"),
                format!("{}, ${cop_register}", fields.rt),
                InstructionClass::Coprocessor,
            );
            decoded.register_write = Some(RegisterWrite {
                destination: fields.rt,
                expression: ValueExpression::Unknown,
            });
            decoded
        }
        4 | 6 => {
            let mnemonic = if rs == 4 { "mtc" } else { "ctc" };
            let mut decoded = read_only(
                address,
                word,
                &format!("{mnemonic}{coprocessor}"),
                format!("{}, ${cop_register}", fields.rt),
                &[fields.rt],
            );
            decoded.class = InstructionClass::Coprocessor;
            decoded
        }
        8 if fields.rt.0 <= 1 => {
            let condition = fields.rt.0 & 1;
            let target = branch_target(address, fields.immediate);
            let mut decoded = instruction(
                address,
                word,
                format!("bc{coprocessor}{}", if condition == 0 { "f" } else { "t" }),
                target.to_string(),
                InstructionClass::Branch,
            );
            decoded.flow = Flow::Conditional {
                target,
                link: false,
            };
            decoded
        }
        16 if coprocessor == 0 && fields.function == 16 => {
            instruction(address, word, "rfe", "", InstructionClass::System)
        }
        16..=31 => instruction(
            address,
            word,
            format!("cop{coprocessor}"),
            format!("0x{:07x}", word & 0x01ff_ffff),
            InstructionClass::Coprocessor,
        ),
        _ => invalid(address, word),
    }
}

fn coprocessor_memory(
    address: VirtualAddress,
    word: u32,
    fields: Fields,
    load: bool,
) -> DecodedInstruction {
    let coprocessor = fields.opcode & 3;
    let mnemonic = format!("{}c{coprocessor}", if load { "lw" } else { "sw" });
    memory(
        address,
        word,
        fields,
        mnemonic,
        MemorySemantics {
            kind: if load {
                MemoryAccessKind::Load
            } else {
                MemoryAccessKind::Store
            },
            width: MemoryWidth::Word,
            data_register: None,
            load_extension: None,
            writes_gpr: false,
        },
    )
}

fn unknown_write(
    address: VirtualAddress,
    word: u32,
    mnemonic: &'static str,
    destination: Register,
) -> DecodedInstruction {
    let mut decoded = instruction(
        address,
        word,
        mnemonic,
        destination.to_string(),
        InstructionClass::Arithmetic,
    );
    decoded.register_write = Some(RegisterWrite {
        destination,
        expression: ValueExpression::Unknown,
    });
    decoded
}

fn read_only(
    address: VirtualAddress,
    word: u32,
    mnemonic: &str,
    operands: String,
    reads: &[Register],
) -> DecodedInstruction {
    let mut decoded = instruction(
        address,
        word,
        mnemonic,
        operands,
        InstructionClass::Arithmetic,
    );
    decoded.register_reads.extend_from_slice(reads);
    decoded
}

fn exception_instruction(
    address: VirtualAddress,
    word: u32,
    mnemonic: &'static str,
    code: u32,
) -> DecodedInstruction {
    let operands = if code == 0 {
        String::new()
    } else {
        format!("0x{code:x}")
    };
    let mut decoded = instruction(address, word, mnemonic, operands, InstructionClass::System);
    decoded.flow = Flow::Exception;
    decoded
}

fn invalid(address: VirtualAddress, word: u32) -> DecodedInstruction {
    instruction(
        address,
        word,
        ".word",
        format!("0x{word:08x}"),
        InstructionClass::Invalid,
    )
}

fn instruction(
    address: VirtualAddress,
    word: u32,
    mnemonic: impl Into<String>,
    operands: impl Into<String>,
    class: InstructionClass,
) -> DecodedInstruction {
    DecodedInstruction {
        address,
        word,
        mnemonic: mnemonic.into(),
        operands: operands.into(),
        class,
        flow: Flow::Sequential,
        memory: None,
        register_write: None,
        register_reads: Vec::new(),
    }
}

fn sign_extend_16(immediate: u16) -> i32 {
    i32::from(i16::from_ne_bytes(immediate.to_ne_bytes()))
}

fn branch_target(address: VirtualAddress, immediate: u16) -> VirtualAddress {
    address
        .wrapping_add(4)
        .wrapping_add_signed(sign_extend_16(immediate).wrapping_mul(4))
}

#[cfg(test)]
mod tests {
    use super::{
        Flow, InstructionClass, LoadExtension, MemoryAccessKind, Register, ValueExpression, decode,
    };
    use crate::address::VirtualAddress;

    #[test]
    fn decodes_jump_target_in_current_region() {
        let decoded = decode(VirtualAddress::new(0xbfc0_0000), 0x0bf0_0080);
        assert_eq!(
            decoded.flow,
            Flow::DirectJump {
                target: VirtualAddress::new(0xbfc0_0200)
            }
        );
        assert_eq!(decoded.display(), "j 0xbfc00200");
    }

    #[test]
    fn decodes_backward_branch_displacement() {
        let decoded = decode(VirtualAddress::new(0xbfc0_1000), 0x1509_fffc);
        assert_eq!(
            decoded.flow,
            Flow::Conditional {
                target: VirtualAddress::new(0xbfc0_0ff4),
                link: false
            }
        );
    }

    #[test]
    fn recognizes_equal_register_branch_as_unconditional() {
        let decoded = decode(VirtualAddress::new(0xbfc0_2afc), 0x1000_ffff);
        assert_eq!(
            decoded.flow,
            Flow::DirectJump {
                target: VirtualAddress::new(0xbfc0_2afc)
            }
        );
        assert!(decoded.flow.has_delay_slot());
    }

    #[test]
    fn exposes_lui_constant_expression() {
        let decoded = decode(VirtualAddress::new(0xbfc0_0200), 0x3c08_1fa0);
        assert_eq!(
            decoded.register_write.unwrap().destination,
            Register::new(8)
        );
        assert_eq!(
            decoded.register_write.unwrap().expression,
            ValueExpression::Constant { value: 0x1fa0_0000 }
        );
    }

    #[test]
    fn exposes_memory_reference_semantics() {
        let decoded = decode(VirtualAddress::new(0xbfc0_0204), 0x8d09_0010);
        let memory = decoded.memory.unwrap();
        assert_eq!(memory.kind, MemoryAccessKind::Load);
        assert_eq!(memory.base, Register::new(8));
        assert_eq!(memory.data_register, Some(Register::new(9)));
        assert_eq!(memory.load_extension, None);
        assert_eq!(memory.displacement, 16);

        let signed_byte = decode(VirtualAddress::new(0xbfc0_0208), 0x8109_0010);
        assert_eq!(
            signed_byte.memory.unwrap().load_extension,
            Some(LoadExtension::Sign)
        );
        let unsigned_byte = decode(VirtualAddress::new(0xbfc0_020c), 0x9109_0010);
        assert_eq!(
            unsigned_byte.memory.unwrap().load_extension,
            Some(LoadExtension::Zero)
        );
    }

    #[test]
    fn rejects_reserved_primary_opcode() {
        let decoded = decode(VirtualAddress::new(0xbfc0_0200), 0x7c00_0000);
        assert_eq!(decoded.class, InstructionClass::Invalid);
    }
}
