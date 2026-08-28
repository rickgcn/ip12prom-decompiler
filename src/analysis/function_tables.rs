use std::collections::{BTreeMap, BTreeSet};

use crate::address::VirtualAddress;
use crate::analysis::{FunctionPointerTable, FunctionPointerTableEntry, InstructionFacts};
use crate::annotations::AnnotationFile;
use crate::image::{IP12_EXECUTION_REGION, PromImage};
use crate::mips::{
    DecodedInstruction, Flow, MemoryAccessKind, MemoryWidth, Register, ValueExpression, decode,
};

const MAX_LOAD_DISTANCE_WORDS: u32 = 6;
const MAX_SLICE_DISTANCE_WORDS: u32 = 32;
const MAX_SLICE_DEPTH: u32 = 32;
const MAX_INDUCTION_DISTANCE_WORDS: u32 = 32;
const MAX_TABLE_ENTRIES: u32 = 256;
const MIN_STRIDE: u32 = 8;
const MAX_STRIDE: u32 = 256;

pub(super) fn recover(
    image: &PromImage,
    annotations: &AnnotationFile,
    instructions: &BTreeMap<VirtualAddress, DecodedInstruction>,
    facts: &[InstructionFacts],
) -> Vec<FunctionPointerTable> {
    let slicer = BackwardSlicer::new(instructions, facts);
    instructions
        .values()
        .filter_map(|instruction| recover_one(image, annotations, &slicer, instruction))
        .collect()
}

fn recover_one(
    image: &PromImage,
    annotations: &AnnotationFile,
    slicer: &BackwardSlicer<'_>,
    dispatch: &DecodedInstruction,
) -> Option<FunctionPointerTable> {
    let Flow::IndirectCall {
        register: target_register,
        ..
    } = dispatch.flow
    else {
        return None;
    };
    let load = find_target_load(slicer.instructions, dispatch.address, target_register)?;
    let memory = load.memory?;
    let mut address = slicer.register_before(load.address, memory.base, 0)?;
    slicer.coalesce_equivalent_register_terms(load.address, &mut address)?;
    address.add_constant(i64::from(memory.displacement))?;
    if address.terms.len() != 1 {
        let exact_constants = slicer.exact_constants(load.address);
        let preserve = address.stride_symbol();
        address.substitute_constants_except(&exact_constants, preserve)?;
    }
    let (index_register, stride) = if let Some((symbol, coefficient)) = address.single_term() {
        (symbol.register, u32::try_from(coefficient).ok()?)
    } else if address.terms.is_empty() {
        (
            memory.base,
            find_induction_stride(
                slicer.instructions,
                load.address,
                dispatch.address,
                memory.base,
            )?,
        )
    } else {
        return None;
    };
    if !(MIN_STRIDE..=MAX_STRIDE).contains(&stride) || !stride.is_multiple_of(4) {
        return None;
    }
    let start = image.execution_address(VirtualAddress::new(address.wrapped_constant()?))?;
    let (span_end, entries, targets) =
        read_entries(image, annotations, slicer.instructions, start, stride)?;
    Some(FunctionPointerTable {
        dispatch: dispatch.address,
        load: load.address,
        index_register,
        stride,
        start,
        span_end,
        entries,
        targets,
    })
}

fn find_induction_stride(
    instructions: &BTreeMap<VirtualAddress, DecodedInstruction>,
    load: VirtualAddress,
    dispatch: VirtualAddress,
    base_register: Register,
) -> Option<u32> {
    let mut increment = None;
    for distance in 1..=MAX_INDUCTION_DISTANCE_WORDS {
        let address = dispatch.wrapping_add(distance.checked_mul(4)?);
        let instruction = instructions.get(&address)?;
        if let Some(write) = instruction
            .register_write
            .filter(|write| write.destination == base_register)
        {
            let ValueExpression::AddImmediate { source, immediate } = write.expression else {
                return None;
            };
            if source != base_register || immediate <= 0 {
                return None;
            }
            increment = Some((address, u32::try_from(immediate).ok()?));
            break;
        }
    }
    let (increment_address, stride) = increment?;
    for distance in 1..=MAX_INDUCTION_DISTANCE_WORDS {
        let address = increment_address.wrapping_add(distance.checked_mul(4)?);
        let instruction = instructions.get(&address)?;
        if instruction
            .register_write
            .is_some_and(|write| write.destination == base_register)
        {
            return None;
        }
        match instruction.flow {
            Flow::Conditional {
                target,
                link: false,
            } if target == load => return Some(stride),
            Flow::DirectJump { .. }
            | Flow::DirectCall { .. }
            | Flow::IndirectJump { .. }
            | Flow::IndirectCall { .. }
            | Flow::Exception => return None,
            Flow::Sequential | Flow::Conditional { .. } => {}
        }
    }
    None
}

fn find_target_load(
    instructions: &BTreeMap<VirtualAddress, DecodedInstruction>,
    dispatch: VirtualAddress,
    target_register: Register,
) -> Option<&DecodedInstruction> {
    for distance in 1..=MAX_LOAD_DISTANCE_WORDS {
        let address = dispatch.wrapping_add_signed(-i32::try_from(distance * 4).ok()?);
        let instruction = instructions.get(&address)?;
        if instruction
            .register_write
            .is_some_and(|write| write.destination == target_register)
        {
            let memory = instruction.memory?;
            return (memory.kind == MemoryAccessKind::Load
                && memory.width == MemoryWidth::Word
                && memory.data_register == Some(target_register)
                && matches!(instruction.flow, Flow::Sequential))
            .then_some(instruction);
        }
        if !matches!(instruction.flow, Flow::Sequential) {
            return None;
        }
    }
    None
}

fn read_entries(
    image: &PromImage,
    annotations: &AnnotationFile,
    instructions: &BTreeMap<VirtualAddress, DecodedInstruction>,
    start: VirtualAddress,
    stride: u32,
) -> Option<(
    VirtualAddress,
    Vec<FunctionPointerTableEntry>,
    Vec<VirtualAddress>,
)> {
    let region = annotations.non_executable_region(start)?;
    let mut entries = Vec::new();
    let mut targets = BTreeSet::new();
    let mut found_boundary = false;
    for index in 0..=MAX_TABLE_ENTRIES {
        let location = start.wrapping_add(index.checked_mul(stride)?);
        let entry = read_entry(image, annotations, instructions, region, index, location);
        let Some(entry) = entry else {
            found_boundary = true;
            break;
        };
        targets.insert(entry.target);
        entries.push(entry);
    }
    if entries.len() < 2 || !found_boundary {
        return None;
    }
    let span_end = entries.last()?.location.wrapping_add(4);
    Some((span_end, entries, targets.into_iter().collect()))
}

fn read_entry(
    image: &PromImage,
    annotations: &AnnotationFile,
    instructions: &BTreeMap<VirtualAddress, DecodedInstruction>,
    region: usize,
    index: u32,
    location: VirtualAddress,
) -> Option<FunctionPointerTableEntry> {
    if annotations.non_executable_region(location) != Some(region)
        || instructions.contains_key(&location)
    {
        return None;
    }
    let mapped = image.resolve_in(IP12_EXECUTION_REGION, location)?;
    let raw_target = VirtualAddress::new(image.canonical().read_word(mapped.image_offset).ok()?);
    let target = image.execution_address(raw_target)?;
    if !target.is_word_aligned() || annotations.non_executable_region(target).is_some() {
        return None;
    }
    let target_location = image.resolve_in(IP12_EXECUTION_REGION, target)?;
    let target_word = image
        .canonical()
        .read_word(target_location.image_offset)
        .ok()?;
    if !decode(target, target_word).is_valid() {
        return None;
    }
    Some(FunctionPointerTableEntry {
        index,
        location,
        raw_target,
        target,
    })
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct AffineSymbol {
    register: Register,
    origin: Option<VirtualAddress>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AffineExpression {
    constant: i64,
    terms: BTreeMap<AffineSymbol, i64>,
}

impl AffineExpression {
    fn constant(value: u32) -> Self {
        Self {
            constant: i64::from(value),
            terms: BTreeMap::new(),
        }
    }

    fn variable(register: Register, origin: Option<VirtualAddress>) -> Self {
        Self {
            constant: 0,
            terms: BTreeMap::from([(AffineSymbol { register, origin }, 1)]),
        }
    }

    fn add(mut self, other: Self) -> Option<Self> {
        self.add_constant(other.constant)?;
        for (symbol, coefficient) in other.terms {
            self.add_term(symbol, coefficient)?;
        }
        Some(self)
    }

    fn subtract(mut self, other: Self) -> Option<Self> {
        self.add_constant(other.constant.checked_neg()?)?;
        for (symbol, coefficient) in other.terms {
            self.add_term(symbol, coefficient.checked_neg()?)?;
        }
        Some(self)
    }

    fn multiply(mut self, multiplier: i64) -> Option<Self> {
        self.constant = self.constant.checked_mul(multiplier)?;
        for coefficient in self.terms.values_mut() {
            *coefficient = coefficient.checked_mul(multiplier)?;
        }
        Some(self)
    }

    fn add_constant(&mut self, value: i64) -> Option<()> {
        self.constant = self.constant.checked_add(value)?;
        Some(())
    }

    fn add_term(&mut self, symbol: AffineSymbol, coefficient: i64) -> Option<()> {
        let value = self
            .terms
            .get(&symbol)
            .copied()
            .unwrap_or_default()
            .checked_add(coefficient)?;
        if value == 0 {
            self.terms.remove(&symbol);
        } else {
            self.terms.insert(symbol, value);
        }
        Some(())
    }

    fn substitute_constants_except(
        &mut self,
        constants: &BTreeMap<Register, u32>,
        preserve: Option<AffineSymbol>,
    ) -> Option<()> {
        let substitutions: Vec<_> = self
            .terms
            .iter()
            .filter_map(|(symbol, coefficient)| {
                if Some(*symbol) == preserve {
                    return None;
                }
                constants
                    .get(&symbol.register)
                    .map(|value| (*symbol, *coefficient, *value))
            })
            .collect();
        for (symbol, coefficient, value) in substitutions {
            self.terms.remove(&symbol);
            self.add_constant(coefficient.checked_mul(i64::from(value))?)?;
        }
        Some(())
    }

    fn stride_symbol(&self) -> Option<AffineSymbol> {
        let mut candidates = self.terms.iter().filter_map(|(symbol, coefficient)| {
            let stride = u32::try_from(*coefficient).ok()?;
            ((MIN_STRIDE..=MAX_STRIDE).contains(&stride) && stride.is_multiple_of(4))
                .then_some(*symbol)
        });
        let candidate = candidates.next()?;
        candidates.next().is_none().then_some(candidate)
    }

    fn single_term(&self) -> Option<(AffineSymbol, i64)> {
        let (symbol, coefficient) = self.terms.first_key_value()?;
        (self.terms.len() == 1).then_some((*symbol, *coefficient))
    }

    fn wrapped_constant(&self) -> Option<u32> {
        let wrapped = self.constant.rem_euclid(1_i64 << 32);
        u32::try_from(wrapped).ok()
    }
}

struct BackwardSlicer<'a> {
    instructions: &'a BTreeMap<VirtualAddress, DecodedInstruction>,
    facts: BTreeMap<VirtualAddress, &'a InstructionFacts>,
}

impl<'a> BackwardSlicer<'a> {
    fn new(
        instructions: &'a BTreeMap<VirtualAddress, DecodedInstruction>,
        facts: &'a [InstructionFacts],
    ) -> Self {
        Self {
            instructions,
            facts: facts.iter().map(|fact| (fact.address, fact)).collect(),
        }
    }

    fn register_before(
        &self,
        before: VirtualAddress,
        register: Register,
        depth: u32,
    ) -> Option<AffineExpression> {
        if register == Register::ZERO {
            return Some(AffineExpression::constant(0));
        }
        if depth >= MAX_SLICE_DEPTH {
            return None;
        }
        let Some(definition) = self.definition_before(before, register) else {
            return Some(AffineExpression::variable(register, None));
        };
        let Some(write) = definition.register_write else {
            return Some(AffineExpression::variable(
                register,
                Some(definition.address),
            ));
        };
        self.evaluate(write.expression, definition.address, register, depth + 1)
    }

    fn definition_before(
        &self,
        before: VirtualAddress,
        register: Register,
    ) -> Option<&DecodedInstruction> {
        for distance in 1..=MAX_SLICE_DISTANCE_WORDS {
            let address = before.wrapping_add_signed(-i32::try_from(distance * 4).ok()?);
            let instruction = self.instructions.get(&address)?;
            if instruction
                .register_write
                .is_some_and(|write| write.destination == register)
            {
                return Some(instruction);
            }
            if matches!(instruction.flow, Flow::Conditional { link: false, .. })
                && matches!(
                    before.value().wrapping_sub(instruction.address.value()),
                    4 | 8
                )
                && self
                    .instructions
                    .get(&instruction.address.wrapping_add_signed(-8))
                    .is_some_and(|predecessor| !predecessor.flow.has_delay_slot())
            {
                continue;
            }
            if !matches!(instruction.flow, Flow::Sequential) {
                return None;
            }
        }
        None
    }

    fn evaluate(
        &self,
        expression: ValueExpression,
        before: VirtualAddress,
        destination: Register,
        depth: u32,
    ) -> Option<AffineExpression> {
        match expression {
            ValueExpression::Unknown => Some(AffineExpression::variable(destination, Some(before))),
            ValueExpression::Constant { value } => Some(AffineExpression::constant(value)),
            ValueExpression::Copy { source } => self.register_before(before, source, depth),
            ValueExpression::Add { left, right } => self
                .register_before(before, left, depth)?
                .add(self.register_before(before, right, depth)?),
            ValueExpression::Subtract { left, right } => self
                .register_before(before, left, depth)?
                .subtract(self.register_before(before, right, depth)?),
            ValueExpression::AddImmediate { source, immediate } => {
                let mut value = self.register_before(before, source, depth)?;
                value.add_constant(i64::from(immediate))?;
                Some(value)
            }
            ValueExpression::ShiftLeft { source, amount } => self
                .register_before(before, source, depth)?
                .multiply(1_i64.checked_shl(u32::from(amount))?),
            ValueExpression::Or { left, right } | ValueExpression::Xor { left, right } => {
                self.zero_identity(before, left, right, depth)
            }
            ValueExpression::OrImmediate {
                source,
                immediate: 0,
            }
            | ValueExpression::XorImmediate {
                source,
                immediate: 0,
            }
            | ValueExpression::ShiftRightLogical { source, amount: 0 }
            | ValueExpression::ShiftRightArithmetic { source, amount: 0 } => {
                self.register_before(before, source, depth)
            }
            _ => None,
        }
    }

    fn zero_identity(
        &self,
        before: VirtualAddress,
        left: Register,
        right: Register,
        depth: u32,
    ) -> Option<AffineExpression> {
        match (left, right) {
            (source, Register::ZERO) | (Register::ZERO, source) => {
                self.register_before(before, source, depth)
            }
            _ => None,
        }
    }

    fn coalesce_equivalent_register_terms(
        &self,
        before: VirtualAddress,
        expression: &mut AffineExpression,
    ) -> Option<()> {
        if expression.terms.len() < 2 {
            return Some(());
        }
        let registers: BTreeSet<_> = expression
            .terms
            .keys()
            .map(|symbol| symbol.register)
            .collect();
        for register in registers {
            let symbols: Vec<_> = expression
                .terms
                .keys()
                .filter(|symbol| symbol.register == register)
                .copied()
                .collect();
            if symbols.len() < 2 {
                continue;
            }
            let origins: BTreeSet<_> = symbols.iter().filter_map(|symbol| symbol.origin).collect();
            if origins.len() != 1 {
                continue;
            }
            let origin = *origins.first()?;
            let definitions = self
                .instructions
                .range(origin..before)
                .filter(|(_, instruction)| {
                    instruction
                        .register_write
                        .is_some_and(|write| write.destination == register)
                })
                .count();
            if definitions != 1 {
                continue;
            }
            let coefficient = symbols.iter().try_fold(0_i64, |sum, symbol| {
                sum.checked_add(*expression.terms.get(symbol)?)
            })?;
            for symbol in symbols {
                expression.terms.remove(&symbol);
            }
            if coefficient != 0 {
                expression.terms.insert(
                    AffineSymbol {
                        register,
                        origin: Some(origin),
                    },
                    coefficient,
                );
            }
        }
        Some(())
    }

    fn exact_constants(&self, address: VirtualAddress) -> BTreeMap<Register, u32> {
        let mut values: BTreeMap<Register, BTreeSet<u32>> = BTreeMap::new();
        for constant in self
            .facts
            .get(&address)
            .into_iter()
            .flat_map(|fact| &fact.constants)
        {
            values
                .entry(constant.register)
                .or_default()
                .insert(constant.value);
        }
        values
            .into_iter()
            .filter_map(|(register, values)| {
                (values.len() == 1).then(|| (register, *values.first().expect("one value")))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::recover;
    use crate::address::{ImageOffset, VirtualAddress};
    use crate::analysis::{InstructionFacts, KnownRegisterValue};
    use crate::annotations::{AnnotationFile, RegionAnnotation, RegionKind};
    use crate::image::{IP12_EXECUTION_BASE, IP12_PROM_SIZE, PromImage};
    use crate::mips::decode;
    use std::collections::BTreeMap;

    #[test]
    fn recovers_a_strided_function_pointer_field() {
        let mut canonical = vec![0_u8; IP12_PROM_SIZE];
        let words = [
            (0x1f0, 0x8c82_0000),
            (0x1f4, 0x0000_0000),
            (0x1f8, 0x1040_000d),
            (0x1fc, 0x0000_0000),
            (0x200, 0x0002_40c0),
            (0x204, 0x0102_4023),
            (0x208, 0x0008_4080),
            (0x20c, 0x3c09_bfc0),
            (0x210, 0x0128_4821),
            (0x214, 0x1420_0006),
            (0x218, 0x0120_5021),
            (0x21c, 0x8d59_0300),
            (0x220, 0x0000_0000),
            (0x224, 0x0320_f809),
            (0x228, 0x0000_0000),
            (0x300, 0xbfc0_0400),
            (0x31c, 0xbfc0_0410),
            (0x400, 0x03e0_0008),
            (0x404, 0x0000_0000),
            (0x410, 0x03e0_0008),
            (0x414, 0x0000_0000),
        ];
        for (offset, word) in words {
            write_word(&mut canonical, offset, word);
        }
        let image = image_from_canonical(&canonical);
        let mut annotations = AnnotationFile::empty(&image);
        annotations.regions.push(RegionAnnotation {
            start: VirtualAddress::new(0xbfc0_0300),
            end: VirtualAddress::new(0xbfc0_0400),
            kind: RegionKind::NonExecutable,
            name: "Synthetic function table".to_owned(),
        });
        let instructions = (0x1f0..=0x228)
            .step_by(4)
            .map(|offset| {
                let address = IP12_EXECUTION_BASE.wrapping_add(offset);
                let word = image
                    .canonical()
                    .read_word(ImageOffset::new(offset))
                    .unwrap();
                (address, decode(address, word))
            })
            .collect::<BTreeMap<_, _>>();
        let facts = [InstructionFacts {
            address: VirtualAddress::new(0xbfc0_021c),
            constants: vec![KnownRegisterValue {
                register: crate::mips::Register::new(2),
                value: 0,
            }],
        }];
        let tables = recover(&image, &annotations, &instructions, &facts);
        assert_eq!(tables.len(), 1);
        let table = &tables[0];
        assert_eq!(table.dispatch, VirtualAddress::new(0xbfc0_0224));
        assert_eq!(table.start, VirtualAddress::new(0xbfc0_0300));
        assert_eq!(table.stride, 28);
        assert_eq!(table.entries.len(), 2);
        assert_eq!(
            table.targets,
            [
                VirtualAddress::new(0xbfc0_0400),
                VirtualAddress::new(0xbfc0_0410)
            ]
        );
    }

    #[test]
    fn recovers_an_induction_pointer_field_after_a_guard_delay_slot() {
        let mut canonical = vec![0_u8; IP12_PROM_SIZE];
        let words = [
            (0x200, 0x3c10_bfc0),
            (0x204, 0x2610_0300),
            (0x208, 0x1420_000a),
            (0x20c, 0x0000_0000),
            (0x210, 0x8e19_0000),
            (0x214, 0x0000_0000),
            (0x218, 0x0320_f809),
            (0x21c, 0x0000_0000),
            (0x220, 0x2610_001c),
            (0x224, 0x0208_082b),
            (0x228, 0x1420_fff9),
            (0x22c, 0x0000_0000),
            (0x300, 0xbfc0_0400),
            (0x31c, 0xbfc0_0410),
            (0x400, 0x03e0_0008),
            (0x404, 0x0000_0000),
            (0x410, 0x03e0_0008),
            (0x414, 0x0000_0000),
        ];
        for (offset, word) in words {
            write_word(&mut canonical, offset, word);
        }
        let image = image_from_canonical(&canonical);
        let mut annotations = AnnotationFile::empty(&image);
        annotations.regions.push(RegionAnnotation {
            start: VirtualAddress::new(0xbfc0_0300),
            end: VirtualAddress::new(0xbfc0_0400),
            kind: RegionKind::NonExecutable,
            name: "Synthetic induction table".to_owned(),
        });
        let instructions = (0x200..=0x22c)
            .step_by(4)
            .map(|offset| {
                let address = IP12_EXECUTION_BASE.wrapping_add(offset);
                let word = image
                    .canonical()
                    .read_word(ImageOffset::new(offset))
                    .unwrap();
                (address, decode(address, word))
            })
            .collect::<BTreeMap<_, _>>();

        let tables = recover(&image, &annotations, &instructions, &[]);

        assert_eq!(tables.len(), 1);
        let table = &tables[0];
        assert_eq!(table.dispatch, VirtualAddress::new(0xbfc0_0218));
        assert_eq!(table.load, VirtualAddress::new(0xbfc0_0210));
        assert_eq!(table.start, VirtualAddress::new(0xbfc0_0300));
        assert_eq!(table.stride, 28);
        assert_eq!(table.entries.len(), 2);
    }

    fn image_from_canonical(canonical: &[u8]) -> PromImage {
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
