# IP12 PROM Decompiler

`ip12prom-decompiler` is an original Rust tool for lossless, auditable analysis
and reassembly of the 256 KiB PROM images used by SGI IP12 systems. It validates
the fixed firmware vectors, discovers reachable MIPS-I code, constructs a CFG,
propagates register constants to a fixed point, recovers bounded jump tables
and strided function-pointer fields, classifies every indirect transfer, and
identifies strings and IP12 hardware references.

The repository contains no firmware dumps or proprietary platform headers.
Inputs are opened read-only and all generated files are written below the
requested output directory.

## Image model

IP12 dumps use swapped byte lanes within each 16-bit halfword. The loader keeps
the original bytes and derives a separate canonical big-endian image:

```text
raw:       01 00 03 02
canonical: 00 01 02 03
```

Canonical storage is mapped explicitly at the reset KSEG1 address
`0xbfc00000` and at the physical alias `0x1fc00000`. Address conversion always
names a mapping; an image offset is never treated as having one global address.

## Build

Linux and Rust 1.98 or newer are required.

```text
cargo build --release
cargo test
cargo clippy --all-targets --all-features -- -D warnings
cargo rustdoc --all-features -- -D warnings
```

`verify` additionally requires native GNU MIPS binutils at these absolute
paths:

```text
/usr/bin/mips-linux-gnu-as
/usr/bin/mips-linux-gnu-ld
/usr/bin/mips-linux-gnu-objcopy
```

On Debian and Ubuntu, these tools are provided by the
`binutils-mips-linux-gnu` package. Verification starts each tool directly and
does not use a shell or an operating-system compatibility layer.

## Commands

```text
ip12prom-decompiler inspect <PROM> [--annotations annotations.json]
ip12prom-decompiler analyze <PROM> --output <DIRECTORY> [--annotations annotations.json]
ip12prom-decompiler decompile <PROM> --output <DIRECTORY> [--annotations annotations.json]
ip12prom-decompiler verify <PROM> --output <DIRECTORY> [--annotations annotations.json]
```

- `inspect` validates the exact image size, byte-lane transform, mappings, and
  all 64 jump-and-no-op vector slots. It prints JSON and writes nothing.
- `analyze` runs the complete analysis pipeline and writes reports.
- `decompile` also emits GNU MIPS assembly and a linker script.
- `verify` assembles, links, extracts canonical bytes, restores device byte
  lanes, and requires both rebuilt images to be bit-identical to the input.

## Artifacts

Depending on the command, the output directory contains:

```text
manifest.json
analysis.json
audit.json
diagnostics.json
map.svg
source/
  prom.S
  prom.ld
build/
  prom.o
  prom.elf
  prom.canonical.bin
  prom.raw.bin
  roundtrip.json
```

JSON collections and symbols use stable ordering. The manifest records the
size and SHA-256 digest of every other expected artifact. Generated assembly
uses one proven single-word GNU mnemonic for ordinary reachable MIPS-I
instructions. Encodings that GNU syntax cannot express without ambiguity are
emitted as `.word`; their decoded text remains in a comment. Every canonical
word is represented exactly once.

`audit.json` provides compact, machine-readable coverage accounting. It records
every indirect transfer and its evidence, summarizes bounded jump tables and
function-pointer fields, reports final byte classifications independently from
their possibly overlapping evidence categories, and exposes any remaining
unknown ranges. A fully closed analysis has complete byte coverage and zero
unresolved indirect jumps or calls.

## Strict annotations

Annotations are optional JSON documents conforming to
[`schema/annotations.schema.json`](schema/annotations.schema.json). A document
is bound to the SHA-256 of the original device-layout image and rejects unknown
fields, unsupported schema versions, invalid or duplicate symbols, out-of-map
addresses, overlapping data ranges, and code/data conflicts.

```json
{
  "schema_version": 3,
  "image_sha256": "replace-with-the-64-digit-raw-image-sha256",
  "functions": [
    {
      "address": "0xbfc00200",
      "name": "reset_entry",
      "description": "Reset entry reached from vector zero"
    }
  ],
  "code_seeds": [
    {
      "address": "0xbfc04d98",
      "pointer": "0xbfc30ed0"
    }
  ],
  "labels": [
    {
      "address": "0xbfc00234",
      "name": "read_cpu_config"
    }
  ],
  "comments": [
    {
      "address": "0xbfc00234",
      "text": "Read the CPU board control register"
    }
  ],
  "data_ranges": [
    {
      "start": "0xbfc34000",
      "end": "0xbfc34020",
      "kind": "data",
      "name": "example_table"
    }
  ],
  "regions": [
    {
      "start": "0xbfc00000",
      "end": "0xbfc00200",
      "kind": "executable",
      "name": "Firmware vectors"
    }
  ]
}
```

Function annotations seed discovery and establish function identity. Code
seeds start tracing without asserting a function boundary, and validation
requires their cited PROM word to contain the exact target address. Data ranges
constrain classification, symbols and comments enter the source, and named
regions enter reports and the SVG map. The complete validated document is
retained in `analysis.json`.

## Local corpus verification

The integration test searches `IP12_ROM_DIR` first and then the sibling
`../indigo-roms` directory. It validates all three known local inputs without
adding them to Git:

```text
cargo test --test corpus analyzes_every_available_local_corpus_image
cargo test --test corpus round_trips_every_local_corpus_image_with_gnu_binutils -- --ignored --exact
```

## Design and scope

See [`docs/architecture.md`](docs/architecture.md) for the ownership model,
delay-slot handling, fixed-point algorithm, CFG rules, and fidelity invariants.
The hash-bound findings for the primary image are documented in
[`docs/ip12prom-070-8088-002.md`](docs/ip12prom-070-8088-002.md).

The tool deliberately does not implement firmware modification, checksum
repair, emulation, C decompilation, a GUI, semantic naming of every function,
cross-version diffing, or support for unrelated platforms.
