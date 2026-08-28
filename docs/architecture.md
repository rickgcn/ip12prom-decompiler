# Architecture

The design separates byte fidelity, address interpretation, MIPS semantics,
analysis, presentation, and external tool execution. No analysis phase owns or
mutates the input file.

## Module boundaries

```text
image + address
    -> vector
    -> mips
    -> analysis/discovery <-> analysis/dataflow
    -> analysis/cfg
    -> analysis/classify + hardware
    -> emitter + artifact
    -> toolchain
```

- `image` owns distinct raw and canonical byte buffers. The halfword lane
  transform is an involution, so canonical bytes can always return to the
  original device layout.
- `address` defines `ImageOffset`, `VirtualAddress`, `PhysicalAddress`,
  `RegionId`, and `ProgramLocation`. A `MappedRegion` is required for every
  storage/address conversion.
- `vector` validates the fixed 64-slot table before general analysis begins.
- `mips` decodes instruction bits into structured flow, memory, register-read,
  and register-write facts. Analysis never parses display strings.
- `analysis` owns discovered instructions, entry evidence, abstract states,
  CFG blocks, function membership, memory references, strings, byte
  classifications, and diagnostics.
- `emitter` consumes immutable image and report values. It cannot change
  classification or instruction semantics.
- `toolchain` invokes absolute GNU MIPS tools through `wsl.exe` without a shell.

## Core invariants

1. Raw input and canonical bytes are distinct types.
2. Every accepted image is exactly `0x40000` bytes.
3. Every vector slot is `j target` followed by `nop`, and every target maps
   back into the PROM execution region.
4. Code discovery starts only from vectors, calls, resolved indirect calls, or
   strict function annotations. A word is not code merely because it decodes.
5. A control-transfer delay slot is included in reachable code even when its
   own encoding is suspicious.
6. Content classification and classification evidence are separate values.
7. Assembly covers each canonical word exactly once.
8. Verification compares both canonical bytes and encoded raw bytes.

## Reachability closure

Discovery and dataflow form a monotone outer loop:

```text
direct seeds
    -> direct reachable code
    -> constant propagation
    -> constant indirect targets
    -> additional reachable code
    -> repeat until no target is added
```

Direct conditional branches enqueue both their target and post-delay
fall-through. Direct calls create function-entry evidence and continue after
the delay slot. Direct jumps do not fall through. Unresolved register jumps
terminate the current trace without inventing a target.

## Delay-slot dataflow

Abstract interpretation uses nodes keyed by an instruction address and an
optional pending transfer. A control instruction first evaluates link effects
and captures any indirect target from its pre-transfer state. Its next node is
the delay instruction carrying the pending transfer. Only after the delay
instruction updates the register state does the engine route to branch, jump,
or return-continuation successors.

The general-purpose register lattice is:

```text
Unknown
Constant(u32)
```

Joining identical constants preserves the value. Every other join becomes
`Unknown`; register zero is always constant zero. Calls conservatively discard
caller-clobbered values while preserving callee-saved registers, the global
pointer, stack pointer, and frame pointer.

## CFG and functions

Leaders include roots, function entries, direct and resolved targets,
post-delay continuations, and the first word after a discontinuity. A block
contains its terminating control instruction and architectural delay slot.

Function recovery starts from entry evidence and traverses every non-call edge.
Block membership is many-to-many: shared tails, vector paths, and tail jumps do
not force one artificial owner. Branch targets become blocks but do not become
functions unless independent entry evidence exists.

## Content and references

Classification runs in evidence order:

1. strict annotated ranges;
2. validated vector and reachable instruction bytes;
3. ASCII strings identified by constant memory targets or propagated pointer
   constants;
4. other referenced data;
5. long `0x00` or `0xff` fill runs;
6. remaining unknown bytes.

MIPS segment addresses are normalized to physical addresses before hardware
catalog lookup. Reports retain both the observed virtual value and normalized
physical value, so a symbolic register name never replaces numeric evidence.

## Source fidelity

Ordinary integer MIPS-I instructions use canonical GNU mnemonics. Branch and
jump targets use generated labels so relocatable assembly can represent the
original displacement or jump field. Instructions with ambiguous assembler
syntax, coprocessor payloads, invalid encodings, and unsupported special forms
fall back to `.word` with decoded context in a comment.

The linker fixes `.prom` at `0xbfc00000` and asserts a size of `0x40000` bytes.
Verification uses `-EB -mips1 -32`, links with the `elf32btsmip` emulation,
extracts the binary, restores the byte lanes, and reports the first mismatch if
either comparison fails.

## Determinism and private inputs

Reports use ordered maps and sets, omit timestamps and absolute input paths,
and record hashes instead of embedding ROM data. Firmware, headers, build
outputs, and generated output directories are ignored by Git. The local corpus
tests read external files but never copy them into the repository.
