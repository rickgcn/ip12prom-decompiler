//! Local, uncommitted IP12 PROM corpus verification.

use std::path::{Path, PathBuf};

use ip12prom_decompiler::analysis;
use ip12prom_decompiler::annotations::AnnotationFile;
use ip12prom_decompiler::artifact;
use ip12prom_decompiler::emitter;
use ip12prom_decompiler::image::{IP12_EXECUTION_BASE, IP12_PROM_SIZE, PromImage};
use ip12prom_decompiler::toolchain::{self, ToolchainConfig};

const CORPUS: [(&str, &str, usize, usize); 3] = [
    (
        "070-8088-001__a.u56",
        "512aa943f3b21c52e4a5725a7c5fb0eb8779aaa012e2de2d165d2bf0388dba43",
        27_801,
        411,
    ),
    (
        "ip12prom.070-8088-002.u56",
        "5c758f4b89dbe5607915c869363af9a231f1a2f4d99baeee7f7fd32739d1d3d0",
        28_333,
        412,
    ),
    (
        "ip12prom.070-8088-xxx.u56",
        "5752bcaf7d66776acc87728ee7cf4669e284b0a12f3535451ddddcf73dc18224",
        28_042,
        416,
    ),
];

#[test]
fn analyzes_every_available_local_corpus_image() {
    let Some(directory) = corpus_directory() else {
        return;
    };
    for (name, expected_hash, expected_instructions, expected_functions) in CORPUS {
        let image = PromImage::load(&directory.join(name)).unwrap();
        assert_eq!(image.raw_sha256(), expected_hash);
        let report = analysis::analyze(&image, &AnnotationFile::empty(&image)).unwrap();
        assert_eq!(report.vectors.slots.len(), 64);
        assert_eq!(report.vectors.unique_targets.len(), 15);
        assert_eq!(
            report.vectors.slots[0].target,
            IP12_EXECUTION_BASE.wrapping_add(0x200)
        );
        assert_eq!(report.summary.instruction_count, expected_instructions);
        assert_eq!(report.summary.function_count, expected_functions);
        assert!(!report.has_errors());
        assert_complete_content_map(&report);
    }
}

#[test]
#[ignore = "requires the local PROM corpus and native GNU MIPS binutils"]
fn round_trips_every_local_corpus_image_with_gnu_binutils() {
    let directory = corpus_directory().expect("local IP12 PROM corpus is unavailable");
    let temporary = tempfile::tempdir().unwrap();
    for (index, (name, _, _, _)) in CORPUS.into_iter().enumerate() {
        let image = PromImage::load(&directory.join(name)).unwrap();
        let report = analysis::analyze(&image, &AnnotationFile::empty(&image)).unwrap();
        let source = emitter::emit(&image, &report).unwrap();
        let output = temporary.path().join(index.to_string());
        artifact::write_source(&output, &source).unwrap();
        let roundtrip = toolchain::verify(&output, &image, &ToolchainConfig::default()).unwrap();
        assert!(roundtrip.is_bit_identical(), "round trip failed for {name}");
    }
}

fn corpus_directory() -> Option<PathBuf> {
    if let Some(directory) = std::env::var_os("IP12_ROM_DIR").map(PathBuf::from) {
        return corpus_is_complete(&directory).then_some(directory);
    }
    let sibling = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()?
        .join("indigo-roms");
    corpus_is_complete(&sibling).then_some(sibling)
}

fn corpus_is_complete(directory: &Path) -> bool {
    CORPUS
        .iter()
        .all(|(name, _, _, _)| directory.join(name).is_file())
}

fn assert_complete_content_map(report: &analysis::AnalysisReport) {
    assert_eq!(report.content.first().unwrap().start, IP12_EXECUTION_BASE);
    assert_eq!(
        report.content.last().unwrap().end,
        IP12_EXECUTION_BASE.wrapping_add(u32::try_from(IP12_PROM_SIZE).unwrap())
    );
    for pair in report.content.windows(2) {
        assert_eq!(pair[0].end, pair[1].start);
    }
}
