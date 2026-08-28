//! Deterministic GNU MIPS assembly and linker-script emission.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use thiserror::Error;

use crate::address::VirtualAddress;
use crate::analysis::{AnalysisReport, ContentKind};
use crate::image::{IP12_EXECUTION_BASE, PromImage};

/// Errors that prevent deterministic source emission.
#[derive(Debug, Error)]
pub enum EmitterError {
    /// One symbol name was assigned to multiple addresses.
    #[error("symbol {name:?} is assigned to both {first} and {second}")]
    SymbolConflict {
        /// Conflicting symbol.
        name: String,
        /// First address.
        first: VirtualAddress,
        /// Second address.
        second: VirtualAddress,
    },
}

/// Reassemblable source files generated from one analysis report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EmittedSource {
    /// GNU MIPS assembly covering every canonical PROM byte.
    pub assembly: String,
    /// GNU linker script fixing the PROM load address and size.
    pub linker_script: String,
}

/// Emits lossless GNU MIPS source for the complete canonical image.
///
/// Every word is emitted from its original bits. Reachable instruction text is
/// retained as a comment, so assembler aliases or version changes cannot alter
/// the rebuilt bytes.
///
/// # Errors
///
/// Returns [`EmitterError::SymbolConflict`] when a strict annotation assigns a
/// reserved or duplicated symbol to a different address.
pub fn emit(image: &PromImage, report: &AnalysisReport) -> Result<EmittedSource, EmitterError> {
    let symbols = build_symbols(report)?;
    let instructions: BTreeMap<VirtualAddress, &crate::mips::DecodedInstruction> = report
        .instructions
        .iter()
        .map(|instruction| (instruction.address, instruction))
        .collect();
    let comments: BTreeMap<VirtualAddress, Vec<String>> =
        report
            .annotations
            .comments
            .iter()
            .fold(BTreeMap::new(), |mut comments, annotation| {
                comments
                    .entry(annotation.address)
                    .or_default()
                    .push(sanitize_comment(&annotation.text));
                comments
            });
    let string_values: BTreeMap<VirtualAddress, String> = report
        .strings
        .iter()
        .map(|string| (string.address, sanitize_comment(&string.value)))
        .collect();

    let mut assembly = String::from(
        ".section .prom,\"a\",@progbits\n\
         .set mips1\n\
         .set noreorder\n\
         .set noat\n\
         .set nomacro\n\n",
    );
    let (words, remainder) = image.canonical().bytes().as_chunks::<4>();
    debug_assert!(remainder.is_empty());
    let mut content_index = 0_usize;
    let mut address = IP12_EXECUTION_BASE;
    for bytes in words {
        while report
            .content
            .get(content_index)
            .is_some_and(|range| range.end <= address)
        {
            content_index += 1;
        }
        if let Some(names) = symbols.by_address.get(&address) {
            assembly.push('\n');
            for name in names {
                if symbols.function_names.contains(name) {
                    let _ = writeln!(assembly, ".globl {name}\n.type {name}, @function");
                }
                assembly.push_str(name);
                assembly.push_str(":\n");
            }
        }
        if let Some(lines) = comments.get(&address) {
            for line in lines {
                let _ = writeln!(assembly, "    # {line}");
            }
        }
        if let Some(value) = string_values.get(&address) {
            let _ = writeln!(assembly, "    # ASCII: {value}");
        }
        let word = u32::from_be_bytes(*bytes);
        let detail = instructions
            .get(&address)
            .map(|instruction| instruction.display());
        if let Some(assembly_instruction) = instructions
            .get(&address)
            .and_then(|instruction| emitted_instruction(instruction, &symbols))
        {
            let _ = writeln!(
                assembly,
                "    {assembly_instruction:<36} # {address}: 0x{word:08x}"
            );
            address = address.wrapping_add(4);
            continue;
        }
        let detail = detail.unwrap_or_else(|| {
            report
                .content
                .get(content_index)
                .map_or("unclassified bytes", |range| {
                    content_description(range.kind)
                })
                .to_owned()
        });
        let _ = writeln!(assembly, "    .word 0x{word:08x}    # {address}: {detail}");
        address = address.wrapping_add(4);
    }

    Ok(EmittedSource {
        assembly,
        linker_script: linker_script(),
    })
}

fn build_symbols(report: &AnalysisReport) -> Result<EmissionSymbols, EmitterError> {
    let mut table = SymbolTable::default();
    let mut functions = BTreeSet::new();
    table.insert("_start".to_owned(), IP12_EXECUTION_BASE)?;
    functions.insert("_start".to_owned());
    for function in &report.annotations.functions {
        if let Some(name) = &function.name {
            table.insert(name.clone(), function.address)?;
            functions.insert(name.clone());
        }
    }
    for label in &report.annotations.labels {
        table.insert(label.name.clone(), label.address)?;
    }
    for function in &report.functions {
        if function.name.is_none() {
            let name = table.insert_auto(
                &format!("func_{:08x}", function.entry.value()),
                function.entry,
            );
            functions.insert(name);
        }
    }
    for block in &report.basic_blocks {
        if !table.by_address.contains_key(&block.start) {
            table.insert_auto(&format!("loc_{:08x}", block.start.value()), block.start);
        }
    }
    for slot in &report.vectors.slots {
        table.insert_auto(&format!("vector_{:02}", slot.index), slot.address);
    }
    Ok(EmissionSymbols {
        by_address: table.by_address,
        function_names: functions,
    })
}

struct EmissionSymbols {
    by_address: BTreeMap<VirtualAddress, BTreeSet<String>>,
    function_names: BTreeSet<String>,
}

fn emitted_instruction(
    instruction: &crate::mips::DecodedInstruction,
    symbols: &EmissionSymbols,
) -> Option<String> {
    let canonical = instruction.lossless_assembly()?;
    if matches!(instruction.mnemonic.as_str(), "div" | "divu") {
        return Some(format!(
            "{} $zero, {}",
            instruction.mnemonic, instruction.operands
        ));
    }
    let target = instruction.flow.direct_target();
    let Some(target) = target else {
        return Some(canonical);
    };
    let label = symbols.by_address.get(&target)?.iter().next()?;
    if instruction.class == crate::mips::InstructionClass::Branch {
        let (registers, _) = instruction.operands.rsplit_once(", ")?;
        return Some(format!("{} {registers}, {label}", instruction.mnemonic));
    }
    match instruction.flow {
        crate::mips::Flow::DirectJump { .. } | crate::mips::Flow::DirectCall { .. } => {
            Some(format!("{} {label}", instruction.mnemonic))
        }
        crate::mips::Flow::Sequential
        | crate::mips::Flow::Conditional { .. }
        | crate::mips::Flow::IndirectJump { .. }
        | crate::mips::Flow::IndirectCall { .. }
        | crate::mips::Flow::Exception => Some(canonical),
    }
}

#[derive(Default)]
struct SymbolTable {
    by_address: BTreeMap<VirtualAddress, BTreeSet<String>>,
    by_name: BTreeMap<String, VirtualAddress>,
}

impl SymbolTable {
    fn insert(&mut self, name: String, address: VirtualAddress) -> Result<(), EmitterError> {
        if let Some(first) = self.by_name.get(&name) {
            if *first != address {
                return Err(EmitterError::SymbolConflict {
                    name,
                    first: *first,
                    second: address,
                });
            }
            return Ok(());
        }
        self.by_name.insert(name.clone(), address);
        self.by_address.entry(address).or_default().insert(name);
        Ok(())
    }

    fn insert_auto(&mut self, preferred: &str, address: VirtualAddress) -> String {
        let mut name = preferred.to_owned();
        let mut suffix = 1_u32;
        while self
            .by_name
            .get(&name)
            .is_some_and(|existing| *existing != address)
        {
            name = format!("{preferred}_{suffix}");
            suffix += 1;
        }
        self.by_name.insert(name.clone(), address);
        self.by_address
            .entry(address)
            .or_default()
            .insert(name.clone());
        name
    }
}

fn content_description(kind: ContentKind) -> &'static str {
    match kind {
        ContentKind::Unknown => "unclassified bytes",
        ContentKind::Instruction => "instruction bits",
        ContentKind::Data => "data",
        ContentKind::OpaqueData => "opaque non-executable data",
        ContentKind::String => "string bytes",
        ContentKind::Padding => "padding",
    }
}

fn sanitize_comment(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if matches!(character, '\n' | '\r' | '\t') {
                ' '
            } else {
                character
            }
        })
        .collect()
}

fn linker_script() -> String {
    String::from(
        "OUTPUT_ARCH(mips)\n\
         OUTPUT_FORMAT(\"elf32-tradbigmips\")\n\
         ENTRY(_start)\n\n\
         SECTIONS\n\
         {\n\
           . = 0xbfc00000;\n\
           .prom : { KEEP(*(.prom)) }\n\
           /DISCARD/ : { *(.reginfo) *(.MIPS.abiflags) *(.pdr) *(.comment) *(.note*) }\n\
         }\n\n\
         ASSERT(SIZEOF(.prom) == 0x40000, \"IP12 PROM image must be exactly 256 KiB\")\n",
    )
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::{EmissionSymbols, emitted_instruction, sanitize_comment};
    use crate::address::VirtualAddress;
    use crate::mips::decode;

    #[test]
    fn source_comments_remain_single_line() {
        assert_eq!(sanitize_comment("first\nsecond"), "first second");
    }

    #[test]
    fn unconditional_equal_branch_retains_register_operands() {
        let address = VirtualAddress::new(0xbfc0_0248);
        let instruction = decode(address, 0x1000_ffff);
        let symbols = EmissionSymbols {
            by_address: BTreeMap::from([(address, BTreeSet::from(["loop".to_owned()]))]),
            function_names: BTreeSet::new(),
        };

        assert_eq!(
            emitted_instruction(&instruction, &symbols).as_deref(),
            Some("beq $zero, $zero, loop")
        );
    }
}
