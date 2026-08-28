//! WSL-hosted GNU MIPS build and bit-identical round-trip verification.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::address::ImageOffset;
use crate::image::{CanonicalImage, IP12_PROM_SIZE, ImageError, PromImage, sha256_hex};

/// Default WSL distribution containing the GNU MIPS binutils.
pub const DEFAULT_WSL_DISTRIBUTION: &str = "Ubuntu-24.04";

/// Absolute tool names and WSL distribution used for verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ToolchainConfig {
    /// WSL distribution name.
    pub wsl_distribution: String,
    /// Big-endian-capable MIPS assembler.
    pub assembler: String,
    /// MIPS linker.
    pub linker: String,
    /// GNU binary extraction tool.
    pub objcopy: String,
}

impl Default for ToolchainConfig {
    fn default() -> Self {
        Self {
            wsl_distribution: DEFAULT_WSL_DISTRIBUTION.to_owned(),
            assembler: "/usr/bin/mips-linux-gnu-as".to_owned(),
            linker: "/usr/bin/mips-linux-gnu-ld".to_owned(),
            objcopy: "/usr/bin/mips-linux-gnu-objcopy".to_owned(),
        }
    }
}

/// Toolchain or file-system failure during verification.
#[derive(Debug, Error)]
pub enum ToolchainError {
    /// Build directory creation failed.
    #[error("failed to create build directory {path}: {source}")]
    CreateDirectory {
        /// Requested directory.
        path: String,
        /// File-system error.
        source: std::io::Error,
    },
    /// A required source or rebuilt image could not be read.
    #[error("failed to read {path}: {source}")]
    Read {
        /// Requested file.
        path: String,
        /// File-system error.
        source: std::io::Error,
    },
    /// A rebuilt raw image could not be written.
    #[error("failed to write {path}: {source}")]
    Write {
        /// Requested file.
        path: String,
        /// File-system error.
        source: std::io::Error,
    },
    /// A Windows path cannot be represented as a mounted WSL drive path.
    #[error("path {path} is not an absolute Windows drive path")]
    UnsupportedPath {
        /// Unsupported path.
        path: String,
    },
    /// WSL or a configured tool could not be started.
    #[error("failed to start {tool}: {source}")]
    Spawn {
        /// Logical tool name.
        tool: String,
        /// Process error.
        source: std::io::Error,
    },
    /// A configured tool returned a failure exit status.
    #[error("{tool} failed with status {status}: {stderr}")]
    CommandFailed {
        /// Logical tool name.
        tool: String,
        /// Numeric status or a signal marker.
        status: String,
        /// Captured standard error.
        stderr: String,
        /// Captured standard output.
        stdout: String,
    },
    /// Binary extraction produced the wrong number of bytes.
    #[error("rebuilt canonical image has {actual} bytes; expected {expected}")]
    UnexpectedSize {
        /// Required PROM size.
        expected: usize,
        /// Observed byte count.
        actual: usize,
    },
    /// Canonical image validation failed.
    #[error(transparent)]
    Image(#[from] ImageError),
}

/// First differing byte between expected and rebuilt images.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ByteMismatch {
    /// Byte offset of the first difference.
    pub offset: ImageOffset,
    /// Expected byte, absent when the expected image ended first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<u8>,
    /// Rebuilt byte, absent when the rebuilt image ended first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<u8>,
}

/// Version lines of the exact GNU tools invoked by verification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ToolVersions {
    /// Assembler version line.
    pub assembler: String,
    /// Linker version line.
    pub linker: String,
    /// Binary extraction tool version line.
    pub objcopy: String,
}

/// Deterministic canonical and raw round-trip result.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoundTripReport {
    /// Report schema version.
    pub schema_version: u32,
    /// WSL distribution used for the build.
    pub wsl_distribution: String,
    /// Exact tool version lines.
    pub tools: ToolVersions,
    /// Expected canonical hash.
    pub expected_canonical_sha256: String,
    /// Rebuilt canonical hash.
    pub rebuilt_canonical_sha256: String,
    /// Whether canonical bytes are bit-identical.
    pub canonical_identical: bool,
    /// First canonical mismatch, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_first_mismatch: Option<ByteMismatch>,
    /// Expected device-layout hash.
    pub expected_raw_sha256: String,
    /// Rebuilt device-layout hash.
    pub rebuilt_raw_sha256: String,
    /// Whether device-layout bytes are bit-identical.
    pub raw_identical: bool,
    /// First raw mismatch, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_first_mismatch: Option<ByteMismatch>,
}

impl RoundTripReport {
    /// Reports whether both canonical and device-layout comparisons succeeded.
    #[must_use]
    pub const fn is_bit_identical(&self) -> bool {
        self.canonical_identical && self.raw_identical
    }
}

/// Assembles, links, extracts, re-encodes, and compares one emitted PROM.
///
/// The source files must already exist at `source/prom.S` and
/// `source/prom.ld` beneath `output`.
///
/// # Errors
///
/// Returns [`ToolchainError`] when paths cannot be mapped to WSL, a tool fails,
/// an expected file cannot be read or written, or extraction has the wrong
/// fixed PROM size. Byte mismatches are represented in the returned report.
pub fn verify(
    output: &Path,
    image: &PromImage,
    config: &ToolchainConfig,
) -> Result<RoundTripReport, ToolchainError> {
    let output = absolute_path(output)?;
    let source = output.join("source").join("prom.S");
    let linker_script = output.join("source").join("prom.ld");
    ensure_readable(&source)?;
    ensure_readable(&linker_script)?;
    let build = output.join("build");
    fs::create_dir_all(&build).map_err(|source| ToolchainError::CreateDirectory {
        path: build.display().to_string(),
        source,
    })?;
    let object = build.join("prom.o");
    let elf = build.join("prom.elf");
    let canonical_path = build.join("prom.canonical.bin");
    let raw_path = build.join("prom.raw.bin");
    let paths = WslPaths {
        source: to_wsl_path(&source)?,
        linker_script: to_wsl_path(&linker_script)?,
        object: to_wsl_path(&object)?,
        elf: to_wsl_path(&elf)?,
        canonical: to_wsl_path(&canonical_path)?,
    };

    let tools = ToolVersions {
        assembler: tool_version(config, &config.assembler, "assembler")?,
        linker: tool_version(config, &config.linker, "linker")?,
        objcopy: tool_version(config, &config.objcopy, "objcopy")?,
    };
    run_wsl(
        config,
        &config.assembler,
        "assembler",
        &["-EB", "-mips1", "-32", "-o", &paths.object, &paths.source],
    )?;
    run_wsl(
        config,
        &config.linker,
        "linker",
        &[
            "-EB",
            "-m",
            "elf32btsmip",
            "-T",
            &paths.linker_script,
            "-o",
            &paths.elf,
            &paths.object,
        ],
    )?;
    run_wsl(
        config,
        &config.objcopy,
        "objcopy",
        &["-O", "binary", &paths.elf, &paths.canonical],
    )?;

    let rebuilt_canonical = read_file(&canonical_path)?;
    if rebuilt_canonical.len() != IP12_PROM_SIZE {
        return Err(ToolchainError::UnexpectedSize {
            expected: IP12_PROM_SIZE,
            actual: rebuilt_canonical.len(),
        });
    }
    let rebuilt_raw = CanonicalImage::new(rebuilt_canonical.clone())?.encode();
    fs::write(&raw_path, rebuilt_raw.bytes()).map_err(|source| ToolchainError::Write {
        path: raw_path.display().to_string(),
        source,
    })?;

    let canonical_mismatch = first_mismatch(image.canonical().bytes(), &rebuilt_canonical);
    let raw_mismatch = first_mismatch(image.raw().bytes(), rebuilt_raw.bytes());
    Ok(RoundTripReport {
        schema_version: 1,
        wsl_distribution: config.wsl_distribution.clone(),
        tools,
        expected_canonical_sha256: image.canonical_sha256().to_owned(),
        rebuilt_canonical_sha256: sha256_hex(&rebuilt_canonical),
        canonical_identical: canonical_mismatch.is_none(),
        canonical_first_mismatch: canonical_mismatch,
        expected_raw_sha256: image.raw_sha256().to_owned(),
        rebuilt_raw_sha256: sha256_hex(rebuilt_raw.bytes()),
        raw_identical: raw_mismatch.is_none(),
        raw_first_mismatch: raw_mismatch,
    })
}

struct WslPaths {
    source: String,
    linker_script: String,
    object: String,
    elf: String,
    canonical: String,
}

fn tool_version(
    config: &ToolchainConfig,
    program: &str,
    logical_name: &str,
) -> Result<String, ToolchainError> {
    let output = run_wsl(config, program, logical_name, &["--version"])?;
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_owned())
}

fn run_wsl(
    config: &ToolchainConfig,
    program: &str,
    logical_name: &str,
    arguments: &[&str],
) -> Result<Output, ToolchainError> {
    let output = Command::new("wsl.exe")
        .args(["-d", &config.wsl_distribution, "--", program])
        .args(arguments)
        .output()
        .map_err(|source| ToolchainError::Spawn {
            tool: logical_name.to_owned(),
            source,
        })?;
    if output.status.success() {
        Ok(output)
    } else {
        Err(ToolchainError::CommandFailed {
            tool: logical_name.to_owned(),
            status: output.status.code().map_or_else(
                || "terminated by signal".to_owned(),
                |code| code.to_string(),
            ),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            stdout: String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        })
    }
}

fn absolute_path(path: &Path) -> Result<PathBuf, ToolchainError> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        std::env::current_dir()
            .map(|current| current.join(path))
            .map_err(|source| ToolchainError::Read {
                path: path.display().to_string(),
                source,
            })
    }
}

fn ensure_readable(path: &Path) -> Result<(), ToolchainError> {
    fs::metadata(path)
        .map(|_| ())
        .map_err(|source| ToolchainError::Read {
            path: path.display().to_string(),
            source,
        })
}

fn read_file(path: &Path) -> Result<Vec<u8>, ToolchainError> {
    fs::read(path).map_err(|source| ToolchainError::Read {
        path: path.display().to_string(),
        source,
    })
}

fn to_wsl_path(path: &Path) -> Result<String, ToolchainError> {
    windows_path_to_wsl(&path.display().to_string())
}

fn windows_path_to_wsl(path: &str) -> Result<String, ToolchainError> {
    let normalized = path.strip_prefix(r"\\?\").unwrap_or(path);
    let bytes = normalized.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'\\' | b'/')
    {
        return Err(ToolchainError::UnsupportedPath {
            path: path.to_owned(),
        });
    }
    let drive = char::from(bytes[0]).to_ascii_lowercase();
    let remainder = normalized[3..].replace('\\', "/");
    Ok(format!("/mnt/{drive}/{remainder}"))
}

fn first_mismatch(expected: &[u8], actual: &[u8]) -> Option<ByteMismatch> {
    let shared = expected.len().min(actual.len());
    let offset = expected[..shared]
        .iter()
        .zip(&actual[..shared])
        .position(|(expected, actual)| expected != actual)
        .or_else(|| (expected.len() != actual.len()).then_some(shared))?;
    Some(ByteMismatch {
        offset: ImageOffset::new(u32::try_from(offset).expect("PROM mismatch offset fits in u32")),
        expected: expected.get(offset).copied(),
        actual: actual.get(offset).copied(),
    })
}

#[cfg(test)]
mod tests {
    use super::{first_mismatch, windows_path_to_wsl};
    use crate::address::ImageOffset;

    #[test]
    fn maps_windows_drive_path_without_shell_quoting() {
        assert_eq!(
            windows_path_to_wsl(r"C:\Users\Example Dir\prom.S").unwrap(),
            "/mnt/c/Users/Example Dir/prom.S"
        );
    }

    #[test]
    fn reports_first_byte_or_length_mismatch() {
        let mismatch = first_mismatch(&[1, 2, 3], &[1, 9, 3]).unwrap();
        assert_eq!(mismatch.offset, ImageOffset::new(1));
        let length = first_mismatch(&[1, 2], &[1]).unwrap();
        assert_eq!(length.offset, ImageOffset::new(1));
        assert_eq!(length.actual, None);
    }
}
