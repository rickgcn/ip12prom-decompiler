//! Lossless SGI IP12 PROM image analysis and reassembly support.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(rustdoc::broken_intra_doc_links)]

pub mod address;
pub mod analysis;
pub mod annotations;
pub mod artifact;
pub mod diagnostic;
pub mod emitter;
pub mod hardware;
pub mod image;
pub mod mips;
pub mod toolchain;
pub mod vector;
