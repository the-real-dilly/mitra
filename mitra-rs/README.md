# mitra-rs

A zero-dependency, streaming, 64-bit Rust reimplementation and improvement of Ange Albertini's [Mitra](../README.md) polyglot & polymock generator, designed to handle multi-gigabyte (> 4 GiB) files with constant `O(1)` memory.

## Key Improvements Over Python `mitra`

### 1. Constant-Memory (`O(1)` RAM) Streaming Architecture
- **Piece-table `Plan` & `Segment` engine** ([`src/io.rs`](src/io.rs)): Input files are never loaded wholesale into RAM. Headers/tables are inspected with random-access reads (`FileExt::read_at`), scattered offset relocations are spliced via `Patch` lists (`O(K log K)` in patch count instead of `O(N * K)` full-buffer copies), and output is streamed in 1 MiB chunks directly to disk.
- **Streaming SHA-256 & CRC-32** ([`src/crypto.rs`](src/crypto.rs)): Output filenames (`<layout>-<T1>-<T2>.<sha256_8>.<exts>`) and PNG/ZIP/Ogg checksums are computed on the fly during streaming.
- **O(1) `prewrap_len` & virtual `--pad`**: Computes LEB128 / ue7 / Ogg lacing / MP4 / ZIP64 header sizes analytically without allocating `b"\0" * parasite_len`, and supports virtual padding (`--pad`) without allocating memory.
- **Streaming split payloads (`-s`)**: Uses a deterministic xoshiro256++ PRNG to stream separated crypto-polyglot payloads in 1 MiB chunks.
- **Measured memory**: ~11.6 MiB peak RSS even when generating **4.5 GB (> 4 GiB)** polyglots on disk.

### 2. Full 64-Bit (`u64`) & Large-File Format Support
- **ZIP / ZIP64**: Zero-recompression streaming parasitizer; automatically emits ZIP64 Local File Header extra fields, relocates Central Directory offsets to ZIP64 extra fields, and emits ZIP64 EOCD + Locator when exceeding 4 GiB.
- **MP4 / ISOBMFF**: Automatically emits 64-bit extended `free` boxes (`size = 1`, `u64` length) above 4 GiB, recursively parses box hierarchies to relocate both `stco` and `co64`, and automatically upgrades 32-bit `stco` boxes to 64-bit `co64` (adjusting ancestor box sizes) when offsets cross 4 GiB.
- **JP2 (JPEG 2000)**: Automatically emits 64-bit extended `free` boxes above 4 GiB.
- **EBML (Matroska / WebM)**: Dynamically upgrades 4-byte VINT (256 MiB cap) to 8-byte VINT (up to **72 PiB**).
- **TAR**: Supports 11-digit octal up to 8 GiB − 1 and automatically switches to GNU base-256 (`0x80` prefix) above 8 GiB, plus streaming reverse-parasite Zipper.
- **TIFF & BigTIFF**: Relocates multi-strip `StripOffsets`, `TileOffsets`, out-of-line tag values, `SubIFDs`, `ExifIFD`, and `GPSIFD`, plus full 64-bit **BigTIFF** (`II\x2b\x00` / `MM\x00\x2b`) support.
- **PDF**: Pure-Rust streaming parasitizer (zero `PyMuPDF`/`fitz` dependency!) supporting arbitrary classic-xref PDFs up to 10 GB (10-digit xref limit) while preserving all existing objects, outlines, and metadata verbatim.
- **ELF**: Supports ELF32 & ELF64 (LE and BE) with > 4 GiB ELF64 support; only relocates section/program headers whose offsets are `>= cut`.
- **WASM, BPG, PostScript, AR, RTF**: 64-bit LEB128 / ue7 / streaming balanced-parens / 10-digit decimal AR (~9.3 GiB) / dynamic `\binN` RTF (~2 GiB).
- **Multi-chunk streaming (`--chunked`)**: Automatically splits oversized payloads into valid multi-chunk/multi-frame sequences for GIF (255 B subblocks), JPEG (COM markers), PNG (`cOMM` chunks), Ogg (pages), FLAC (`APPLICATION` blocks), ZSTD/LZ4 (skippable frames), and ID3v2 (frames).

### 3. Upstream Bug Fixes
- **CPIO**: Fixed 16-bit filesize truncation to proper 32-bit PDP-11 word order (up to 4 GiB).
- **OGG**: Fixed segment lacing from base-256 to base-255 (`0xFF`) and exact 65,025-byte single-page limit.
- **BPG**: Fixed `ue7_dec` continuation check (`< 0x80` instead of `<= 0x80`) and `parasite_o = cut + prewrap`.
- **Java Class**: Fixed `CONSTANT_Long` / `CONSTANT_Double` occupying 2 constant pool slots and added tags 17/19/20.
- **ICC**: Fixed tag-table cut offset (off-by-12 bug).
- **FLAC**: Properly transfers the last-metadata-block (`0x80`) flag when inserting after a single `STREAMINFO` block.
- **PE**: Reads actual `e_lfanew`, `FileAlignment`, supports PE32/PE32+/ARM64, relocates Security Directory & COFF symbol table, automatically tries both `PE(hdr)` and `PE(sec)`, and fixes `OverlapPE` variable-prewrap calculation for BPG/WASM/CPIO.
- **SVG**: Fixed `NameError` in parasite splicing.

## Build & Usage

Zero external crates — builds offline with standard Rust (`rustc`/`cargo`):

```bash
cd mitra-rs
cargo build --release
cargo test
```

### `mitra` CLI

```bash
# List all 49 supported formats and their large-file capacities
./target/release/mitra --list-formats

# Inspect a file's detected format, cut point, cavity, and max parasite size
./target/release/mitra --inspect ../input/mp4.mp4

# Generate polyglots (Stack, Cavity, Parasite, Zipper) in both orders
./target/release/mitra -r -o out/ ../input/png.png ../input/dicom.dcm

# Embed a multi-gigabyte binary payload into a ZIP (produces valid ZIP64) or MP4 (64-bit free + co64)
./target/release/mitra -f -o out/ ../input/zip.zip huge_5gb_file.bin

# Embed a large payload into chunk-bounded formats (GIF/JPG/OGG/FLAC/PNG/ZST)
./target/release/mitra -f --chunked -o out/ ../input/jpg.jpg large_payload.bin

# Near-polyglots with overlapping headers and split crypto-polyglot payloads
./target/release/mitra --overlap -s -o out/ --splitdir split/ ../input/jpg.jpg ../input/bmp.bmp
```

### `mocky` CLI

```bash
# Generate a combined polymock (streams host file in O(1) RAM)
./target/release/mocky -c -o out/ ../input/pdf.pdf
```

## Hardware-accelerated hashing, progress, verification

- **CRC-32**: PCLMULQDQ folding on x86_64 (slice-by-8 fallback); **SHA-256**: SHA-NI (x86_64) / ARMv8 SHA2 (aarch64), scalar fallback, runtime-detected. Run `mitra --backends` to see what is used.
- **Progress + ETA**: `--progress` (auto-enabled on a TTY, `--no-progress` to disable) draws to stderr.
- **Verify**: `--verify` checks every output after writing (chunk CRCs, ZIP central directory, MP4 offsets, PDF xref, ...). `--verify-file <path>` checks an existing polyglot (Mitra filenames are used as hints).

## Batch pairing

    python3 scripts/batch_polyglots.py SOURCES -o OUT [--seed N] [--verify] [--max-pairs N] [--dry-run]

`SOURCES` holds one sub-folder per file type. The script pairs files from different folders, writes polyglots to `OUT` plus `manifest.json`, and never reuses an input file (override with `--allow-reuse`). Pairs that mitra cannot combine consume nothing.

## Layout filter and JSON

    mitra --layouts S,P a.pdf b.zip      # only Stack and Parasite (S,C,P,Z,O,OR)
    mitra --json a.pdf b.zip             # JSON array on stdout; human logs go to stderr
