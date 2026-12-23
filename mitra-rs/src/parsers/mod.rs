//! Registry of all 49 file format parsers (matching mitra.py detection order).

pub mod archives;
pub mod blob;
pub mod containers;
pub mod dcm;
pub mod documents;
pub mod executables;
pub mod images;
pub mod media_captures;
pub mod simple;

use crate::format::FormatParser;
use crate::io::InputFile;
use std::io;

type Detector = fn(&InputFile) -> io::Result<Option<Box<dyn FormatParser>>>;

/// Ordered list of detectors matching `mitra.py`'s `PARSERS` precedence.
/// Note: in `mitra.py`, the loop doesn't break on first match (so later detectors override earlier ones,
/// e.g. `pe_hdr` overrides `pe_sec`, `id3v1` overrides earlier if footer present, `pdfc` overrides `pdf`).
/// Wait: we want the EXACT same semantics! Wait: `pe_sec` is listed BEFORE `pe_hdr` in `mitra.py`
/// (`pe_sec, pe_hdr`), which means in `mitra.py` `pe_hdr` wins unless we check `pe_sec` too!
/// Even better: for PE files, if `pe_hdr` can't fit a large parasite (> ~200 bytes), `mitra-rs` can
/// ALSO automatically try `PE(sec)` (which handles up to 4 GiB!) — huge improvement for large files!
const DETECTORS: &[Detector] = &[
    // magic at 0
    simple::detect_arj,
    archives::detect_ar,
    images::detect_bmp,
    images::detect_bpg,
    archives::detect_cpio,
    archives::detect_cab,
    containers::detect_ebml,
    executables::detect_elf,
    media_captures::detect_flac,
    media_captures::detect_flv,
    images::detect_gif,
    images::detect_icc,
    images::detect_ico,
    images::detect_ilda,
    executables::detect_java,
    images::detect_jp2,
    images::detect_jpg,
    simple::detect_lnk,
    media_captures::detect_id3v2,
    executables::detect_nes,
    containers::detect_ogg,
    media_captures::detect_pcap,
    media_captures::detect_pcapng,
    executables::detect_pe_sec,
    executables::detect_pe_hdr,
    images::detect_png,
    images::detect_psd,
    containers::detect_riff,
    simple::detect_svg,
    images::detect_tiff,
    archives::detect_wad,
    executables::detect_wasm,
    simple::detect_xz,
    archives::detect_zstd,
    // magic potentially further but checked at 0
    simple::detect_7z,
    containers::detect_mp4,
    documents::detect_pdf,
    archives::detect_gzip,
    simple::detect_bzip2,
    documents::detect_postscript,
    archives::detect_zip,
    simple::detect_rar,
    documents::detect_rtf,
    // magic further
    dcm::detect_dcm,
    archives::detect_tar,
    simple::detect_pdfc,
    simple::detect_iso,
    // footer
    simple::detect_id3v1,
];

/// Identify the primary format of `file` (matching `mitra.py` last-match precedence).
pub fn detect_format(file: &InputFile) -> io::Result<Option<Box<dyn FormatParser>>> {
    let mut matched: Option<Box<dyn FormatParser>> = None;
    for detector in DETECTORS {
        if let Some(parser) = detector(file)? {
            matched = Some(parser);
        }
    }
    Ok(matched)
}

/// Identify ALL matching format interpretations for `file` (e.g., both `PE(sec)` and `PE(hdr)`
/// for PE files, so large parasites automatically work with `PE(sec)`!).
pub fn detect_all_formats(file: &InputFile) -> io::Result<Vec<Box<dyn FormatParser>>> {
    let mut matches = Vec::new();
    for detector in DETECTORS {
        if let Some(parser) = detector(file)? {
            matches.push(parser);
        }
    }
    Ok(matches)
}

/// Static list of all supported format names and descriptions for `--list-formats`.
pub const SUPPORTED_FORMATS: &[(&str, &str, &str)] = &[
    ("7Z", "7-Zip", "Any offset (u64::MAX)"),
    ("AR", "Ar / Unix archiver", "Parasite up to 9.3 GiB + wrappend"),
    ("Arj", "Arj / Archived by Robert Jung", "Start offset up to 128 KiB"),
    ("BIN", "Binary blob (-f)", "Any offset (u64::MAX)"),
    ("BMP", "BMP / Windows Bitmap", "Parasite up to 4 GiB"),
    ("BPG", "BPG / Better Portable Graphics", "64-bit ue7 parasite (> 4 GiB)"),
    ("BZ2", "BZ2 / bzip2", "Appended data"),
    ("CAB", "CAB / Microsoft Cabinet", "Parasite up to 4 GiB"),
    ("CPIO", "CPIO (binary)", "32-bit PDP-11 parasite up to 4 GiB"),
    ("DCM", "DICOM", "128B cavity + 4 GiB parasite + Zipper"),
    ("EBML", "EBML / Matroska / WebM", "8-byte VINT parasite (up to 72 PiB)"),
    ("ELF", "ELF 32/64 (LE/BE)", "Parasite (> 4 GiB on ELF64)"),
    ("Flac", "FLAC", "16 MiB single / unlimited chunked"),
    ("FLV", "FLV / Flash Video", "Parasite up to 4 GiB"),
    ("GIF", "GIF87a / GIF89a", "255B single / unlimited subblocks"),
    ("GZ", "gzip", "FEXTRA parasite up to 64 KiB"),
    ("ICC", "ICC Color Profile", "Parasite up to 4 GiB"),
    ("ICO", "Windows Icon", "Parasite up to 4 GiB"),
    ("ID3v1", "MP3 ID3v1 Footer", "Footer-only (O(1) tail detection)"),
    ("ID3v2", "MP3 ID3v2.3/2.4", "256 MiB syncsafe parasite"),
    ("ILDA", "ILDA Vector Image", "192 KiB RGB palette parasite"),
    ("ISO", "ISO 9660 Image", "32 KiB pre-cavity"),
    ("Java", "Java Class", "64 KiB UTF-8 constant pool parasite"),
    ("JP2", "JPEG 2000", "64-bit extended free box (> 4 GiB)"),
    ("JPG", "JPEG / JFIF", "64 KiB single / unlimited COM chunked + Over4/5"),
    ("LNK", "Windows Shell Link", "Appended data"),
    ("MP4", "MP4 / MOV (ISOBMFF)", "64-bit free box + co64 + auto stco->co64 (> 4 GiB)"),
    ("NES", "iNES ROM", "512B trainer parasite"),
    ("OGG", "Ogg Container", "65 KiB page / unlimited multi-page"),
    ("PCAP", "Libpcap Capture", "2.5 MiB packet parasite"),
    ("PCAPNG", "PCAP Next Generation", "4 GiB custom block parasite"),
    ("PDF", "Portable Document Format", "Pure-Rust streaming parasite (up to 10 GB)"),
    ("PDFC", "PDF (1018B cavity)", "1018B pre-cavity"),
    ("PE(hdr)", "PE (DOS-to-PE gap)", "Header slack parasite"),
    ("PE(sec)", "PE (pre-section)", "4 GiB parasite (PE32/PE32+/ARM64)"),
    ("PNG", "PNG Image", "2 GiB single / unlimited chunked (streaming CRC32)"),
    ("PS", "PostScript", "Streaming balanced-parens (> 4 GiB)"),
    ("PSD", "Adobe Photoshop", "4 GiB 8BIM resource parasite"),
    ("RAR", "RAR v4 / v5", "Any offset (u64::MAX)"),
    ("RIFF", "RIFF / RIFX (WAV/AVI)", "4 GiB JUNK chunk parasite"),
    ("RTF", "Rich Text Format", "Dynamic \\binN parasite (up to 2 GiB)"),
    ("SVG", "Scalable Vector Graphics", "XML comment (disabled by default)"),
    ("TAR", "POSIX / GNU TAR", "8 GiB octal / >8 GiB base-256 + Zipper"),
    ("TIFF", "TIFF / BigTIFF", "Multi-strip/tile + 64-bit BigTIFF (> 4 GiB)"),
    ("WAD", "Doom IWAD / PWAD", "4 GiB lump-relocated parasite"),
    ("WASM", "WebAssembly", "64-bit LEB128 custom section + wrappend (> 4 GiB)"),
    ("XZ", "XZ Compressed Stream", "Footer-enforced"),
    ("Zip", "ZIP / ZIP64", "Zero-recompression streaming + ZIP64 (> 4 GiB)"),
    ("ZST", "Zstandard / LZ4", "4 GiB frame / unlimited multi-frame + wrappend"),
];
