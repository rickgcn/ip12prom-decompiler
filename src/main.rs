//! Command-line entry point for IP12 PROM analysis.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use serde::Serialize;

use ip12prom_decompiler::analysis;
use ip12prom_decompiler::annotations::AnnotationFile;
use ip12prom_decompiler::artifact::{self, ArtifactProfile};
use ip12prom_decompiler::emitter;
use ip12prom_decompiler::image::{ImageSummary, PromImage};
use ip12prom_decompiler::toolchain::{self, ToolchainConfig};
use ip12prom_decompiler::vector::VectorTable;

#[derive(Parser)]
#[command(version, about = "Losslessly analyze and rebuild SGI IP12 PROM images")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate the image layout and fixed firmware vectors.
    Inspect(InputArguments),
    /// Produce deterministic analysis artifacts.
    Analyze(OutputArguments),
    /// Produce analysis artifacts and reassemblable GNU MIPS source.
    Decompile(OutputArguments),
    /// Rebuild emitted source and require bit-identical canonical and raw images.
    Verify(VerifyArguments),
}

#[derive(Args)]
struct InputArguments {
    /// Device-layout IP12 PROM dump.
    rom: PathBuf,
    /// Optional strict annotation JSON bound to the input SHA-256.
    #[arg(long)]
    annotations: Option<PathBuf>,
}

#[derive(Args)]
struct OutputArguments {
    /// Device-layout IP12 PROM dump.
    rom: PathBuf,
    /// Output directory for deterministic artifacts.
    #[arg(long)]
    output: PathBuf,
    /// Optional strict annotation JSON bound to the input SHA-256.
    #[arg(long)]
    annotations: Option<PathBuf>,
}

#[derive(Args)]
struct VerifyArguments {
    /// Device-layout IP12 PROM dump.
    rom: PathBuf,
    /// Output directory for deterministic artifacts and build products.
    #[arg(long)]
    output: PathBuf,
    /// Optional strict annotation JSON bound to the input SHA-256.
    #[arg(long)]
    annotations: Option<PathBuf>,
}

#[derive(Serialize)]
struct InspectReport {
    schema_version: u32,
    image: ImageSummary,
    vectors: VectorTable,
    annotation_counts: AnnotationCounts,
}

#[derive(Serialize)]
struct AnnotationCounts {
    functions: usize,
    code_seeds: usize,
    relocated_code: usize,
    register_continuations: usize,
    labels: usize,
    comments: usize,
    data_ranges: usize,
    regions: usize,
}

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Inspect(arguments) => inspect(&arguments),
        Command::Analyze(arguments) => analyze_command(&arguments, false),
        Command::Decompile(arguments) => analyze_command(&arguments, true),
        Command::Verify(arguments) => verify_command(&arguments),
    }
}

fn inspect(arguments: &InputArguments) -> Result<()> {
    let image = load_image(&arguments.rom)?;
    let annotations = load_annotations(arguments.annotations.as_deref(), &image)?;
    let vectors = VectorTable::parse(&image).context("firmware vector validation failed")?;
    let report = InspectReport {
        schema_version: 1,
        image: ImageSummary::from(&image),
        vectors,
        annotation_counts: AnnotationCounts {
            functions: annotations.functions.len(),
            code_seeds: annotations.code_seeds.len(),
            relocated_code: annotations.relocated_code.len(),
            register_continuations: annotations.register_continuations.len(),
            labels: annotations.labels.len(),
            comments: annotations.comments.len(),
            data_ranges: annotations.data_ranges.len(),
            regions: annotations.regions.len(),
        },
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&report).context("failed to serialize inspection report")?
    );
    Ok(())
}

fn analyze_command(arguments: &OutputArguments, include_source: bool) -> Result<()> {
    let image = load_image(&arguments.rom)?;
    let annotations = load_annotations(arguments.annotations.as_deref(), &image)?;
    let report = analysis::analyze(&image, &annotations).context("PROM analysis failed")?;
    artifact::write_analysis(&arguments.output, &report)
        .context("failed to write analysis artifacts")?;
    let profile = if include_source {
        let source = emitter::emit(&image, &report).context("source emission failed")?;
        artifact::write_source(&arguments.output, &source)
            .context("failed to write source artifacts")?;
        ArtifactProfile::Decompilation
    } else {
        ArtifactProfile::Analysis
    };
    artifact::finalize_manifest(&arguments.output, &report, profile)
        .context("failed to finalize artifact manifest")?;
    print_summary(&report, &arguments.output);
    Ok(())
}

fn verify_command(arguments: &VerifyArguments) -> Result<()> {
    let image = load_image(&arguments.rom)?;
    let annotations = load_annotations(arguments.annotations.as_deref(), &image)?;
    let report = analysis::analyze(&image, &annotations).context("PROM analysis failed")?;
    artifact::write_analysis(&arguments.output, &report)
        .context("failed to write analysis artifacts")?;
    let source = emitter::emit(&image, &report).context("source emission failed")?;
    artifact::write_source(&arguments.output, &source)
        .context("failed to write source artifacts")?;
    let roundtrip = toolchain::verify(&arguments.output, &image, &ToolchainConfig::default())
        .context("GNU MIPS round-trip build failed")?;
    artifact::write_roundtrip(&arguments.output, &roundtrip)
        .context("failed to write round-trip report")?;
    artifact::finalize_manifest(&arguments.output, &report, ArtifactProfile::Verification)
        .context("failed to finalize artifact manifest")?;
    print_summary(&report, &arguments.output);
    if !roundtrip.is_bit_identical() {
        bail!("rebuilt canonical or raw image differs from the input");
    }
    println!("Canonical and raw PROM round trips are bit-identical.");
    Ok(())
}

fn load_image(path: &Path) -> Result<PromImage> {
    PromImage::load(path).with_context(|| format!("failed to load {}", path.display()))
}

fn load_annotations(path: Option<&Path>, image: &PromImage) -> Result<AnnotationFile> {
    path.map_or_else(
        || Ok(AnnotationFile::empty(image)),
        |path| {
            AnnotationFile::load(path, image)
                .with_context(|| format!("failed to load strict annotations {}", path.display()))
        },
    )
}

fn print_summary(report: &analysis::AnalysisReport, output: &Path) {
    println!(
        "Wrote {} instructions, {} blocks, {} functions, {} memory references, and {} strings to {}.",
        report.summary.instruction_count,
        report.summary.basic_block_count,
        report.summary.function_count,
        report.summary.memory_reference_count,
        report.summary.string_count,
        output.display()
    );
    println!(
        "Classified {} of {} bytes; {} remain unknown. Indirect transfers: {} PROM-resolved, {} relocated-code, {} external, {} returns, {} saved continuations, {} exception returns, {} dynamic calls, {} unresolved jumps, {} unresolved calls.",
        report.audit.classified_bytes,
        report.audit.image_bytes,
        report.audit.unknown_bytes,
        report.audit.indirect_transfers.resolved,
        report.audit.indirect_transfers.relocated_code,
        report.audit.indirect_transfers.external,
        report.audit.indirect_transfers.returns,
        report.audit.indirect_transfers.saved_continuations,
        report.audit.indirect_transfers.exception_returns,
        report.audit.indirect_transfers.dynamic_calls,
        report.audit.indirect_transfers.unresolved_jumps,
        report.audit.indirect_transfers.unresolved_calls,
    );
}
