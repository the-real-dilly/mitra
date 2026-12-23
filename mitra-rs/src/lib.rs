//! `mitra-rs`: A streaming, 64-bit Rust polyglot and polymock file generator
//! inspired by Ange Albertini's Mitra.
//!
//! Improvements over Python `mitra`:
//! - Constant O(1) memory streaming I/O (piece-table plans + 1 MiB buffers + streaming SHA-256/CRC32)
//! - Full 64-bit (`u64`) offset arithmetic supporting > 4 GiB files
//! - 64-bit format extensions: ZIP64 (zero-recompression!), MP4 64-bit `free` + `co64` (+ auto
//!   `stco`->`co64` upgrade), JP2 64-bit `free`, EBML 8-byte VINT (72 PiB), BigTIFF, ELF64,
//!   GNU base-256 TAR (> 8 GiB), 64-bit WASM LEB128, 64-bit BPG ue7, pure-Rust streaming PDF (10 GB)
//! - Streaming multi-chunk mode (`--chunked`) for GIF, JPG, PNG, OGG, FLAC, ZSTD, ID3v2
//! - Fixes numerous upstream bugs (CPIO 16-bit size truncation, OGG base-256 vs base-255 lacing,
//!   BPG `ue7_dec` & `parasite_o`, ELF `sh_offset >= cut`, Java Long/Double 2-slot pool entries,
//!   ICC tag-table cut off-by-12, FLAC last-metadata-block flag, TIFF multi-strip/tiles/SubIFDs,
//!   PE real `e_lfanew`/`FileAlignment`/Security Dir, `OverlapPE` variable prewrap, SVG NameError)

pub mod crypto;
pub mod format;
pub mod io;
pub mod layouts;
pub mod parsers;
pub mod progress;
pub mod verify;
pub mod sigs;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

use crate::format::{BuildOptions, FormatParser};
use crate::io::{InputFile, SourceId, Sources};
use crate::layouts::{run_all_layouts, try_parasite, GeneratedPolyglot};
use crate::parsers::blob::BlobParser;
use crate::parsers::{detect_all_formats, detect_format};
use std::sync::Arc;

/// High-level API: run Mitra on two `InputFile`s and return all generated polyglots.
pub fn run_mitra(
    mut f1: InputFile,
    mut f2: InputFile,
    opts: &BuildOptions,
) -> std::io::Result<Vec<GeneratedPolyglot>> {
    if opts.pad_bytes > 0 {
        f1.set_min_pad(opts.pad_bytes, 0x01);
        f2.set_min_pad(opts.pad_bytes, 0x01);
    }

    let f1 = Arc::new(f1);
    let f2 = Arc::new(f2);

    let all1 = detect_all_formats(&f1)?;
    let fmt1: Box<dyn FormatParser> = match all1.last() {
        Some(_) => detect_format(&f1)?.unwrap(),
        None => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Unknown type file 1 ({}) - aborting.", f1.name()),
            ));
        }
    };
    let extra_pe_sec_1 = if fmt1.meta().short_type == "PE(hdr)" {
        all1.into_iter().find(|p| p.meta().short_type == "PE(sec)")
    } else {
        None
    };

    let all2 = detect_all_formats(&f2)?;
    let fmt2: Box<dyn FormatParser> = match detect_format(&f2)? {
        Some(p) => p,
        None if opts.force_blob => Box::new(BlobParser::new()),
        None => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Unknown type file 2 ({}) (try -f ?) - aborting.", f2.name()),
            ));
        }
    };
    let extra_pe_sec_2 = if fmt2.meta().short_type == "PE(hdr)" {
        all2.into_iter().find(|p| p.meta().short_type == "PE(sec)")
    } else {
        None
    };

    if fmt1.meta().short_type == fmt2.meta().short_type {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Same file types ({}) - aborting.", fmt1.meta().short_type),
        ));
    }

    let mut sources = Sources::new();
    let id1: SourceId = sources.add(Arc::clone(&f1));
    let id2: SourceId = sources.add(Arc::clone(&f2));

    let mut results = run_all_layouts(&f1, id1, fmt1.as_ref(), &f2, id2, fmt2.as_ref(), &sources, opts)?;
    if let Some(pe_sec) = &extra_pe_sec_1 {
        if let Some(res) = try_parasite(&f1, id1, pe_sec.as_ref(), &f2, id2, fmt2.as_ref(), &sources, opts)? {
            results.push(res);
        }
    }

    if opts.reverse {
        if opts.verbose {
            eprintln!("> REVERSE: Switching files order\n>");
        }
        results.extend(run_all_layouts(
            &f2,
            id2,
            fmt2.as_ref(),
            &f1,
            id1,
            fmt1.as_ref(),
            &sources,
            opts,
        )?);
        if let Some(pe_sec) = &extra_pe_sec_2 {
            if let Some(res) = try_parasite(&f2, id2, pe_sec.as_ref(), &f1, id1, fmt1.as_ref(), &sources, opts)? {
                results.push(res);
            }
        }
    }

    Ok(results)
}
