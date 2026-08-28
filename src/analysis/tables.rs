use std::collections::{BTreeMap, BTreeSet};

use crate::address::VirtualAddress;
use crate::analysis::{JumpTable, JumpTableEntry};
use crate::annotations::AnnotationFile;
use crate::image::{IP12_EXECUTION_REGION, PromImage};
use crate::mips::{
    DecodedInstruction, Flow, MemoryAccessKind, MemoryWidth, Register, ValueExpression, decode,
};

const MAX_LOAD_DISTANCE_WORDS: u32 = 4;
const MAX_BOUND_DISTANCE_WORDS: u32 = 16;
const MAX_JUMP_TABLE_ENTRIES: u32 = 256;

pub(super) fn recover(
    image: &PromImage,
    annotations: &AnnotationFile,
    instructions: &BTreeMap<VirtualAddress, DecodedInstruction>,
) -> Vec<JumpTable> {
    instructions
        .values()
        .filter_map(|instruction| recover_one(image, annotations, instructions, instruction))
        .collect()
}

fn recover_one(
    image: &PromImage,
    annotations: &AnnotationFile,
    instructions: &BTreeMap<VirtualAddress, DecodedInstruction>,
    dispatch: &DecodedInstruction,
) -> Option<JumpTable> {
    let target_register = match dispatch.flow {
        Flow::IndirectJump { register } if register != Register::RA => register,
        Flow::Sequential
        | Flow::Conditional { .. }
        | Flow::DirectJump { .. }
        | Flow::DirectCall { .. }
        | Flow::IndirectJump { .. }
        | Flow::IndirectCall { .. }
        | Flow::Exception => return None,
    };
    let (load_address, load) = find_target_load(instructions, dispatch.address, target_register)?;
    let add = instruction_before(instructions, load_address, 1)?;
    let upper = instruction_before(instructions, load_address, 2)?;
    let shift = instruction_before(instructions, load_address, 3)?;

    let memory = load.memory?;
    if memory.kind != MemoryAccessKind::Load
        || memory.width != MemoryWidth::Word
        || memory.base != Register::AT
        || memory.data_register != Some(target_register)
    {
        return None;
    }
    let shift_write = shift.register_write?;
    let ValueExpression::ShiftLeft {
        source: index_register,
        amount: 2,
    } = shift_write.expression
    else {
        return None;
    };
    let scaled_register = shift_write.destination;
    if !matches!(shift.flow, Flow::Sequential) {
        return None;
    }
    if !writes_sum_of(add, Register::AT, Register::AT, scaled_register) {
        return None;
    }
    let upper_constant = match upper.register_write {
        Some(write)
            if write.destination == Register::AT && matches!(upper.flow, Flow::Sequential) =>
        {
            match write.expression {
                ValueExpression::Constant { value } => value,
                _ => return None,
            }
        }
        _ => return None,
    };
    let (bound, guard, default_target, entry_count) =
        find_bound_and_guard(instructions, shift.address, index_register)?;

    let raw_start =
        VirtualAddress::new(upper_constant.wrapping_add_signed(i32::from(memory.displacement)));
    let start = image.execution_address(raw_start)?;
    if !start.is_word_aligned() {
        return None;
    }
    let (end, entries, targets) =
        read_entries(image, annotations, instructions, start, entry_count)?;
    Some(JumpTable {
        dispatch: dispatch.address,
        target_register,
        index_register,
        bound,
        guard,
        default_target,
        load: load_address,
        start,
        end,
        entries,
        targets,
    })
}

fn read_entries(
    image: &PromImage,
    annotations: &AnnotationFile,
    instructions: &BTreeMap<VirtualAddress, DecodedInstruction>,
    start: VirtualAddress,
    entry_count: u32,
) -> Option<(VirtualAddress, Vec<JumpTableEntry>, Vec<VirtualAddress>)> {
    let byte_count = entry_count.checked_mul(4)?;
    let end = VirtualAddress::new(start.value().checked_add(byte_count)?);
    let mut entries = Vec::with_capacity(usize::try_from(entry_count).ok()?);
    let mut targets = BTreeSet::new();
    for index in 0..entry_count {
        let location = start.wrapping_add(index * 4);
        if instructions.contains_key(&location) {
            return None;
        }
        let mapped = image.resolve_in(IP12_EXECUTION_REGION, location)?;
        let word = image.canonical().read_word(mapped.image_offset).ok()?;
        let raw_target = VirtualAddress::new(word);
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
        targets.insert(target);
        entries.push(JumpTableEntry {
            index,
            location,
            raw_target,
            target,
        });
    }
    Some((end, entries, targets.into_iter().collect()))
}

fn find_target_load(
    instructions: &BTreeMap<VirtualAddress, DecodedInstruction>,
    dispatch: VirtualAddress,
    target_register: Register,
) -> Option<(VirtualAddress, &DecodedInstruction)> {
    for distance in 1..=MAX_LOAD_DISTANCE_WORDS {
        let address = dispatch.wrapping_add_signed(-i32::try_from(distance * 4).ok()?);
        let instruction = instructions.get(&address)?;
        if instruction.memory.is_some_and(|memory| {
            memory.kind == MemoryAccessKind::Load
                && memory.width == MemoryWidth::Word
                && memory.data_register == Some(target_register)
        }) {
            return Some((address, instruction));
        }
        if instruction.word != 0 {
            return None;
        }
    }
    None
}

fn instruction_before(
    instructions: &BTreeMap<VirtualAddress, DecodedInstruction>,
    address: VirtualAddress,
    words: u32,
) -> Option<&DecodedInstruction> {
    instructions.get(&address.wrapping_add_signed(-i32::try_from(words * 4).ok()?))
}

fn writes_sum_of(
    instruction: &DecodedInstruction,
    destination: Register,
    left: Register,
    right: Register,
) -> bool {
    instruction.register_write.is_some_and(|write| {
        write.destination == destination
            && matches!(instruction.flow, Flow::Sequential)
            && matches!(
                write.expression,
                ValueExpression::Add {
                    left: actual_left,
                    right: actual_right,
                } if (actual_left == left && actual_right == right)
                    || (actual_left == right && actual_right == left)
            )
    })
}

fn find_bound_and_guard(
    instructions: &BTreeMap<VirtualAddress, DecodedInstruction>,
    shift: VirtualAddress,
    index_register: Register,
) -> Option<(VirtualAddress, VirtualAddress, VirtualAddress, u32)> {
    for distance in 1..=MAX_BOUND_DISTANCE_WORDS {
        let bound = shift.wrapping_add_signed(-i32::try_from(distance * 4).ok()?);
        let instruction = instructions.get(&bound)?;
        let entry_count = match instruction.register_write {
            Some(write) if write.destination == Register::AT => match write.expression {
                ValueExpression::SetLessThanImmediate {
                    source,
                    immediate,
                    signed: false,
                } if source == index_register
                    && (1..=MAX_JUMP_TABLE_ENTRIES).contains(&immediate) =>
                {
                    immediate
                }
                _ => continue,
            },
            _ => continue,
        };
        if !matches!(instruction.flow, Flow::Sequential) {
            continue;
        }
        let (guard, default_target) = find_guard(instructions, bound, shift, index_register)?;
        return Some((bound, guard, default_target, entry_count));
    }
    None
}

fn find_guard(
    instructions: &BTreeMap<VirtualAddress, DecodedInstruction>,
    bound: VirtualAddress,
    shift: VirtualAddress,
    index_register: Register,
) -> Option<(VirtualAddress, VirtualAddress)> {
    let mut address = bound.wrapping_add(4);
    let mut guard = None;
    while address < shift {
        let instruction = instructions.get(&address)?;
        if guard.is_none() {
            if let Some(default_target) = out_of_range_guard(instruction) {
                guard = Some((address, default_target));
            } else if !matches!(instruction.flow, Flow::Sequential)
                || writes_register(instruction, Register::AT)
            {
                return None;
            }
        } else if !matches!(instruction.flow, Flow::Sequential) {
            return None;
        }
        if writes_register(instruction, index_register) {
            return None;
        }
        address = address.wrapping_add(4);
    }
    guard
}

fn out_of_range_guard(instruction: &DecodedInstruction) -> Option<VirtualAddress> {
    let Flow::Conditional {
        target,
        link: false,
    } = instruction.flow
    else {
        return None;
    };
    let opcode = instruction.word >> 26;
    let first = usize::try_from((instruction.word >> 21) & 0x1f).ok()?;
    let second = usize::try_from((instruction.word >> 16) & 0x1f).ok()?;
    (opcode == 4
        && ((first == Register::AT.index() && second == Register::ZERO.index())
            || (first == Register::ZERO.index() && second == Register::AT.index())))
    .then_some(target)
}

fn writes_register(instruction: &DecodedInstruction, register: Register) -> bool {
    instruction
        .register_write
        .is_some_and(|write| write.destination == register)
}

#[cfg(test)]
mod tests {
    use super::recover;
    use crate::address::{ImageOffset, VirtualAddress};
    use crate::annotations::AnnotationFile;
    use crate::image::{IP12_EXECUTION_BASE, IP12_PROM_SIZE, PromImage};
    use crate::mips::decode;
    use std::collections::BTreeMap;

    #[test]
    fn recovers_bounds_checked_word_table() {
        let mut canonical = vec![0_u8; IP12_PROM_SIZE];
        let words = [
            (0x200, 0x2c41_0002),
            (0x204, 0x1020_0009),
            (0x208, 0x0000_0000),
            (0x20c, 0x0002_4080),
            (0x210, 0x3c01_bfc0),
            (0x214, 0x0028_0821),
            (0x218, 0x8c28_0300),
            (0x21c, 0x0000_0000),
            (0x220, 0x0100_0008),
            (0x224, 0x0000_0000),
            (0x240, 0x03e0_0008),
            (0x244, 0x0000_0000),
            (0x250, 0x03e0_0008),
            (0x254, 0x0000_0000),
            (0x300, 0xbfc0_0240),
            (0x304, 0xbfc0_0250),
        ];
        for (offset, word) in words {
            write_word(&mut canonical, offset, word);
        }
        let image = image_from_canonical(&canonical);
        let instructions = (0x200..=0x224)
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
        let tables = recover(&image, &AnnotationFile::empty(&image), &instructions);
        assert_eq!(tables.len(), 1);
        let table = &tables[0];
        assert_eq!(table.dispatch, VirtualAddress::new(0xbfc0_0220));
        assert_eq!(table.bound, VirtualAddress::new(0xbfc0_0200));
        assert_eq!(table.guard, VirtualAddress::new(0xbfc0_0204));
        assert_eq!(table.start, VirtualAddress::new(0xbfc0_0300));
        assert_eq!(table.end, VirtualAddress::new(0xbfc0_0308));
        assert_eq!(
            table.targets,
            [
                VirtualAddress::new(0xbfc0_0240),
                VirtualAddress::new(0xbfc0_0250)
            ]
        );
    }

    #[test]
    fn rejects_a_table_with_an_unmapped_target() {
        let mut canonical = vec![0_u8; IP12_PROM_SIZE];
        let words = [
            (0x200, 0x2c41_0001),
            (0x204, 0x1020_0009),
            (0x208, 0x0000_0000),
            (0x20c, 0x0002_4080),
            (0x210, 0x3c01_bfc0),
            (0x214, 0x0028_0821),
            (0x218, 0x8c28_0300),
            (0x21c, 0x0000_0000),
            (0x220, 0x0100_0008),
            (0x224, 0x0000_0000),
            (0x300, 0xdead_beef),
        ];
        for (offset, word) in words {
            write_word(&mut canonical, offset, word);
        }
        let image = image_from_canonical(&canonical);
        let instructions = (0x200..=0x224)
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
        assert!(recover(&image, &AnnotationFile::empty(&image), &instructions).is_empty());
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
