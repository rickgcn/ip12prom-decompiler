//! Deterministic on-disk analysis, source, and verification artifacts.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::analysis::{AnalysisReport, ContentKind};
use crate::emitter::EmittedSource;
use crate::image::sha256_hex;

/// Errors raised while generating deterministic artifacts.
#[derive(Debug, Error)]
pub enum ArtifactError {
    /// JSON serialization failed.
    #[error("failed to serialize {artifact}: {source}")]
    Serialize {
        /// Artifact name.
        artifact: &'static str,
        /// JSON error.
        source: serde_json::Error,
    },
    /// A directory could not be created.
    #[error("failed to create output directory {path}: {source}")]
    CreateDirectory {
        /// Requested path.
        path: String,
        /// File-system error.
        source: std::io::Error,
    },
    /// An artifact could not be written.
    #[error("failed to write artifact {path}: {source}")]
    Write {
        /// Requested path.
        path: String,
        /// File-system error.
        source: std::io::Error,
    },
    /// An artifact could not be read while finalizing the manifest.
    #[error("failed to read artifact {path}: {source}")]
    Read {
        /// Requested path.
        path: String,
        /// File-system error.
        source: std::io::Error,
    },
}

/// Artifact set written by a command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactProfile {
    /// Analysis JSON, diagnostics, and content map.
    Analysis,
    /// Analysis plus reassemblable source.
    Decompilation,
    /// Decompilation plus GNU toolchain build and round-trip report.
    Verification,
}

/// Machine-readable manifest for all generated files except itself.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArtifactManifest {
    /// Manifest schema version.
    pub schema_version: u32,
    /// Package version that produced the artifacts.
    pub tool_version: String,
    /// SHA-256 of device-layout input bytes.
    pub image_sha256: String,
    /// Artifact records keyed by slash-separated relative path.
    pub artifacts: BTreeMap<String, ArtifactRecord>,
}

/// Hash and size of one generated artifact.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArtifactRecord {
    /// File size in bytes.
    pub size: usize,
    /// Lowercase SHA-256 digest.
    pub sha256: String,
}

/// Writes the common analysis artifacts.
///
/// # Errors
///
/// Returns [`ArtifactError`] when directories, JSON, SVG, or output files
/// cannot be created.
pub fn write_analysis(output: &Path, report: &AnalysisReport) -> Result<(), ArtifactError> {
    create_directory(output)?;
    write_json(&output.join("analysis.json"), "analysis.json", report)?;
    write_json(&output.join("audit.json"), "audit.json", &report.audit)?;
    write_json(
        &output.join("diagnostics.json"),
        "diagnostics.json",
        &DiagnosticsArtifact {
            schema_version: 1,
            diagnostics: &report.diagnostics,
        },
    )?;
    write_text(&output.join("map.svg"), &render_map(report))?;
    Ok(())
}

/// Writes reassemblable assembly and its linker script.
///
/// # Errors
///
/// Returns [`ArtifactError`] when output directories or files cannot be
/// created.
pub fn write_source(output: &Path, source: &EmittedSource) -> Result<(), ArtifactError> {
    let directory = output.join("source");
    create_directory(&directory)?;
    write_text(&directory.join("prom.S"), &source.assembly)?;
    write_text(&directory.join("prom.ld"), &source.linker_script)?;
    Ok(())
}

/// Writes a serializable round-trip report under `build/roundtrip.json`.
///
/// # Errors
///
/// Returns [`ArtifactError`] when JSON serialization or output fails.
pub fn write_roundtrip<T: Serialize>(output: &Path, report: &T) -> Result<(), ArtifactError> {
    write_json(
        &output.join("build").join("roundtrip.json"),
        "roundtrip.json",
        report,
    )
}

/// Recomputes and writes `manifest.json` for the requested artifact profile.
///
/// # Errors
///
/// Returns [`ArtifactError`] when an expected artifact cannot be read or the
/// manifest cannot be serialized and written.
pub fn finalize_manifest(
    output: &Path,
    report: &AnalysisReport,
    profile: ArtifactProfile,
) -> Result<ArtifactManifest, ArtifactError> {
    let mut paths = vec!["analysis.json", "audit.json", "diagnostics.json", "map.svg"];
    if matches!(
        profile,
        ArtifactProfile::Decompilation | ArtifactProfile::Verification
    ) {
        paths.extend(["source/prom.S", "source/prom.ld"]);
    }
    if profile == ArtifactProfile::Verification {
        paths.extend([
            "build/prom.o",
            "build/prom.elf",
            "build/prom.canonical.bin",
            "build/prom.raw.bin",
            "build/roundtrip.json",
        ]);
    }
    let mut artifacts = BTreeMap::new();
    for relative in paths {
        let path = output.join(Path::new(relative));
        let bytes = fs::read(&path).map_err(|source| ArtifactError::Read {
            path: path.display().to_string(),
            source,
        })?;
        artifacts.insert(
            relative.to_owned(),
            ArtifactRecord {
                size: bytes.len(),
                sha256: sha256_hex(&bytes),
            },
        );
    }
    let manifest = ArtifactManifest {
        schema_version: 1,
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        image_sha256: report.image.raw_sha256.clone(),
        artifacts,
    };
    write_json(&output.join("manifest.json"), "manifest.json", &manifest)?;
    Ok(manifest)
}

#[derive(Serialize)]
struct DiagnosticsArtifact<'a> {
    schema_version: u32,
    diagnostics: &'a [crate::diagnostic::Diagnostic],
}

fn write_json(
    path: &Path,
    artifact: &'static str,
    value: &impl Serialize,
) -> Result<(), ArtifactError> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|source| ArtifactError::Serialize { artifact, source })?;
    bytes.push(b'\n');
    write_bytes(path, &bytes)
}

fn write_text(path: &Path, value: &str) -> Result<(), ArtifactError> {
    write_bytes(path, value.as_bytes())
}

fn write_bytes(path: &Path, bytes: &[u8]) -> Result<(), ArtifactError> {
    if let Some(parent) = path.parent() {
        create_directory(parent)?;
    }
    fs::write(path, bytes).map_err(|source| ArtifactError::Write {
        path: path.display().to_string(),
        source,
    })
}

fn create_directory(path: &Path) -> Result<(), ArtifactError> {
    fs::create_dir_all(path).map_err(|source| ArtifactError::CreateDirectory {
        path: path.display().to_string(),
        source,
    })
}

fn render_map(report: &AnalysisReport) -> String {
    const LEFT: f64 = 32.0;
    const WIDTH: f64 = 960.0;
    const SIZE: f64 = 262_144.0;
    let mut svg = String::from(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"1024\" height=\"220\" viewBox=\"0 0 1024 220\">\n\
         <rect width=\"1024\" height=\"220\" fill=\"#111827\"/>\n\
         <text x=\"32\" y=\"30\" fill=\"#f9fafb\" font-family=\"monospace\" font-size=\"16\">IP12 PROM content map</text>\n\
         <rect x=\"32\" y=\"56\" width=\"960\" height=\"52\" fill=\"#374151\"/>\n",
    );
    for range in &report.content {
        let start = f64::from(range.start.value().wrapping_sub(0xbfc0_0000));
        let length = f64::from(range.end.value().wrapping_sub(range.start.value()));
        let x = LEFT + start * WIDTH / SIZE;
        let width = (length * WIDTH / SIZE).max(0.25);
        let _ = writeln!(
            svg,
            "<rect x=\"{x:.3}\" y=\"56\" width=\"{width:.3}\" height=\"52\" fill=\"{}\"/>",
            content_color(range.kind)
        );
    }
    for region in &report.annotations.regions {
        let start = f64::from(region.start.value().wrapping_sub(0xbfc0_0000));
        let length = f64::from(region.end.value().wrapping_sub(region.start.value()));
        let x = LEFT + start * WIDTH / SIZE;
        let width = (length * WIDTH / SIZE).max(0.5);
        let _ = writeln!(
            svg,
            "<rect x=\"{x:.3}\" y=\"52\" width=\"{width:.3}\" height=\"60\" fill=\"none\" stroke=\"#f9fafb\" stroke-width=\"1\"><title>{}</title></rect>",
            xml_escape(&region.name)
        );
    }
    let legend = [
        (ContentKind::Instruction, "instruction"),
        (ContentKind::Data, "data"),
        (ContentKind::OpaqueData, "opaque data"),
        (ContentKind::String, "string"),
        (ContentKind::Padding, "padding"),
        (ContentKind::Unknown, "unknown"),
    ];
    for (index, (kind, label)) in legend.iter().enumerate() {
        let x = 32 + index * 170;
        let _ = writeln!(
            svg,
            "<rect x=\"{x}\" y=\"136\" width=\"14\" height=\"14\" fill=\"{}\"/><text x=\"{}\" y=\"148\" fill=\"#e5e7eb\" font-family=\"monospace\" font-size=\"12\">{label}</text>",
            content_color(*kind),
            x + 20
        );
    }
    let _ = write!(
        svg,
        "<text x=\"32\" y=\"190\" fill=\"#9ca3af\" font-family=\"monospace\" font-size=\"12\">{} instructions · {} functions · {} strings</text>\n</svg>\n",
        report.summary.instruction_count,
        report.summary.function_count,
        report.summary.string_count
    );
    svg
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

const fn content_color(kind: ContentKind) -> &'static str {
    match kind {
        ContentKind::Instruction => "#60a5fa",
        ContentKind::Data => "#f59e0b",
        ContentKind::OpaqueData => "#f97316",
        ContentKind::String => "#34d399",
        ContentKind::Padding => "#6b7280",
        ContentKind::Unknown => "#a78bfa",
    }
}

#[cfg(test)]
mod tests {
    use super::xml_escape;

    #[test]
    fn escapes_region_names_for_svg() {
        assert_eq!(xml_escape("A&B <region>"), "A&amp;B &lt;region&gt;");
    }
}
