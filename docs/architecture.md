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
    -> analysis/tables + analysis/function_tables
    -> analysis/cfg
    -> analysis/classify + hardware + analysis/audit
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
  jump tables, function-pointer fields, indirect-transfer dispositions, CFG
  blocks, function membership, memory references, strings, byte
  classifications, audit records, and diagnostics.
- `emitter` consumes immutable image and report values. It cannot change
  classification or instruction semantics.
- `toolchain` invokes absolute native Linux GNU MIPS tools without a shell.

## Core invariants

1. Raw input and canonical bytes are distinct types.
2. Every accepted image is exactly `0x40000` bytes.
3. Every vector slot is `j target` followed by `nop`, and every target maps
   back into the PROM execution region.
4. Code discovery starts only from vectors, calls, resolved indirect calls,
   strict function annotations, or strict code seeds backed by exact pointer
   words in the image. A word is not code merely because it decodes.
5. A control-transfer delay slot is included in reachable code even when its
   own encoding is suspicious.
6. Content classification and classification evidence are separate values.
7. A non-executable region can close an otherwise untyped byte range as opaque
   data, but it cannot turn the range into a more specific guessed format.
8. Every discovered indirect control transfer has an auditable disposition.
9. Assembly covers each canonical word exactly once.
10. Verification compares both canonical bytes and encoded raw bytes.

## Reachability closure

Discovery and dataflow form a monotone outer loop:

```text
direct seeds
    -> direct reachable code
    -> constant propagation, including immutable PROM loads
    -> constant indirect targets
    -> bounded jump tables and strided function-pointer fields
    -> additional reachable code
    -> repeat until no target is added
```

Direct conditional branches enqueue both their target and post-delay
fall-through. Direct calls create function-entry evidence and continue after
the delay slot. Direct jumps do not fall through. Unresolved register jumps
terminate the current trace without inventing a target.

A bounded jump-table recognizer connects an unsigned guard, scaled index,
immutable PROM load, and register jump. A separate function-table recognizer
uses bounded backward slicing to connect a constant record base, proven stride,
field load, and link-form register jump. It accepts either an affine indexed
address or an induction pointer advanced by a proven positive increment and a
conditional back edge to the load. Equivalent affine terms are coalesced only
when the slice contains exactly one matching register definition. Both table
recognizers retain their loads, bounds, table locations, raw target words, and
normalized targets. Their targets enter the same monotone discovery closure as
direct targets.

## Delay-slot dataflow

Abstract interpretation uses nodes keyed by an instruction address and an
optional pending transfer. A control instruction first evaluates link effects
and captures any indirect target from its pre-transfer state. Its next node is
the delay instruction carrying the pending transfer. Only after the delay
instruction updates the register state does the engine route to branch, jump,
or return-continuation successors.

Each general-purpose register carries a bounded set of observed constants plus
flags for a possible unknown value and saturation. The set is capped at 32
constants. Exact facts are emitted only for a singleton set that excludes
unknown values.

```text
{observed constants} x includes-unknown x saturated
```

Joins union observed constants and unknown-state information. A changing value
arriving over a direct backward edge is widened immediately: its finite
observations remain available as evidence, but the value is marked unknown and
saturated so the interpreter cannot enumerate an unbounded induction sequence.
Register zero is always exact constant zero. Calls conservatively discard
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
2. validated vectors, reachable instructions, and proven dead fall-through;
3. relocated-code evidence on already proven instruction ranges;
4. recovered jump-table and function-pointer entries;
5. ASCII strings identified by constant memory targets or propagated pointer
   constants;
6. code alignment, referenced data, aligned PROM pointers, and pointer-table
   separators;
7. bounded `0x00` or `0xff` fill runs;
8. remaining bytes inside strict non-executable regions as opaque data.

Bytes outside those cases remain `unknown`. The primary hash-bound corpus is
accepted only when its audit reports zero unknown bytes. Evidence categories
may overlap even though final content kinds cannot.

MIPS segment addresses are normalized to physical addresses before hardware
catalog lookup. Reports retain both the observed virtual value and normalized
physical value, so a symbolic register name never replaces numeric evidence.
Exact header-backed registers may also carry named bit masks; approximate
addresses never acquire those symbols or masks.

## Indirect-transfer audit

An indirect transfer is not treated as unresolved merely because it has no
static PROM target. The audit distinguishes:

- PROM targets resolved by propagation, jump tables, function tables, or strict
  continuation evidence;
- architectural and saved-register function returns;
- dynamic calls backed by an exact runtime function-pointer load;
- saved continuations with a guard, handoff, and clear sequence;
- entry and exit of proven runtime-relocated code;
- external constant handoffs;
- exception restore with `rfe` in the delay slot;
- genuinely unresolved jumps and calls.

Every record retains the instruction, target register, disposition, supporting
facts, raw constants, accepted PROM targets, and rejected non-executable
targets. Audit closure requires both unresolved categories to be empty for the
primary corpus.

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
