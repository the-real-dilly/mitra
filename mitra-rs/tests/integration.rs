//! Comprehensive integration, corpus, bug-fix regression, and >4 GiB 64-bit tests for `mitra-rs`.

use mitra_rs::format::BuildOptions;
use mitra_rs::io::{find_subslice, InputFile, Plan, SourceId, Sources};
use mitra_rs::layouts::LayoutKind;
use mitra_rs::parsers::blob::BlobParser;
use mitra_rs::parsers::detect_format;
use mitra_rs::run_mitra;
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn input_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../input")
        .join(name)
}

fn load_input(name: &str) -> InputFile {
    InputFile::open(input_path(name)).expect(&format!("failed to open input/{}", name))
}

fn dry_opts() -> BuildOptions {
    BuildOptions {
        no_file: true,
        ..Default::default()
    }
}

#[test]
fn test_detect_all_corpus_samples() {
    let cases: &[(&str, &str)] = &[
        ("7-zip.7z", "7Z"),
        ("archive.ar", "AR"),
        ("arj.arj", "Arj"),
        ("avi.avi", "RIFF"),
        ("binary.cpio", "CPIO"),
        ("bmp.bmp", "BMP"),
        ("bpg.bpg", "BPG"),
        ("bzip2.bz2", "BZ2"),
        ("cab.cab", "CAB"),
        ("dicom.dcm", "DCM"),
        ("elf.elf", "ELF"),
        ("elf64.elf", "ELF"),
        ("flac.flac", "Flac"),
        ("flv.flv", "FLV"),
        ("gif87.gif", "GIF"),
        ("gif89.gif", "GIF"),
        ("gzip.gz", "GZ"),
        ("icc.icc", "ICC"),
        ("ico.ico", "ICO"),
        ("id3v1.mp3", "ID3v1"),
        ("id3v2.mp3", "ID3v2"),
        ("ilda.ilda", "ILDA"),
        ("iso.iso", "ISO"),
        ("java.class", "Java"),
        ("jp2.jp2", "JP2"),
        ("jpg.jpg", "JPG"),
        ("lz4.lz4", "ZST"),
        ("matroska.mkv", "EBML"),
        ("mp4.mp4", "MP4"),
        ("nes.nes", "NES"),
        ("pcap.pcap", "PCAP"),
        ("pcapng.pcapng", "PCAPNG"),
        ("pdf.pdf", "PDF"),
        ("pe32.exe", "PE(hdr)"),
        ("pe64.exe", "PE(hdr)"),
        ("photoshop.psd", "PSD"),
        ("png.png", "PNG"),
        ("postscript.ps", "PS"),
        ("qt.mov", "MP4"),
        ("rar4.rar", "RAR"),
        ("rar5.rar", "RAR"),
        ("rich.rtf", "RTF"),
        ("riff.wav", "RIFF"),
        ("rifx.wav", "RIFF"),
        ("svg.svg", "SVG"),
        ("tar.tar", "TAR"),
        ("tiff-be.tif", "TIFF"),
        ("tiff-le.tif", "TIFF"),
        ("tiny.flac", "Flac"),
        ("vorbis.ogg", "OGG"),
        ("wad.wad", "WAD"),
        ("wasm.wasm", "WASM"),
        ("webm.webm", "EBML"),
        ("xz.xz", "XZ"),
        ("zip.zip", "Zip"),
        ("zstandard.zst", "ZST"),
    ];

    for &(filename, expected_type) in cases {
        let f = load_input(filename);
        let det = detect_format(&f)
            .unwrap()
            .expect(&format!("failed to detect {}", filename));
        assert_eq!(
            det.meta().short_type, expected_type,
            "wrong format for {}",
            filename
        );
    }
}

#[test]
fn test_stack_cavity_parasite_zipper_layouts() {
    let mut opts = dry_opts();
    opts.reverse = true;

    // PNG + DCM -> Cavity (PNG into DCM) AND Parasite (PNG[DCM]) AND Zipper (DCM^PNG)!
    let res = run_mitra(load_input("png.png"), load_input("dicom.dcm"), &opts).unwrap();
    let kinds: Vec<LayoutKind> = res.iter().map(|r| r.kind).collect();
    assert!(kinds.contains(&LayoutKind::Cavity), "expected Cavity for PNG+DCM");
    assert!(kinds.contains(&LayoutKind::Parasite), "expected Parasite for PNG+DCM");
    assert!(kinds.contains(&LayoutKind::Zipper), "expected Zipper for DCM^PNG");

    // DCM + TIFF -> Zipper (DCM^TIFF)
    let res = run_mitra(load_input("dicom.dcm"), load_input("tiff-le.tif"), &opts).unwrap();
    assert!(
        res.iter().any(|r| r.kind == LayoutKind::Zipper),
        "expected Zipper for DCM^TIFF"
    );

    // TAR + PNG -> Zipper (TAR^PNG)
    let res = run_mitra(load_input("tar.tar"), load_input("png.png"), &opts).unwrap();
    assert!(
        res.iter().any(|r| r.kind == LayoutKind::Zipper),
        "expected Zipper for TAR^PNG"
    );

    // PNG + ZIP -> Stack (PNG-Zip) + Parasite (PNG[Zip])
    let res = run_mitra(load_input("png.png"), load_input("zip.zip"), &opts).unwrap();
    assert!(res.iter().any(|r| r.kind == LayoutKind::Stack));
    assert!(
        res.iter()
            .any(|r| r.kind == LayoutKind::Parasite && r.host_type == "PNG" && r.guest_type == "Zip"),
        "expected PNG[Zip] parasite"
    );

    // Zip + PDF -> Parasite (Zip[PDF]) AND Parasite (PDF[Zip]) AND Stack (PDF-Zip)
    let res = run_mitra(load_input("zip.zip"), load_input("pdf.pdf"), &opts).unwrap();
    assert!(
        res.iter()
            .any(|r| r.kind == LayoutKind::Parasite && r.host_type == "Zip" && r.guest_type == "PDF"),
        "expected Zip[PDF] parasite"
    );
    assert!(
        res.iter()
            .any(|r| r.kind == LayoutKind::Parasite && r.host_type == "PDF" && r.guest_type == "Zip"),
        "expected pure-Rust PDF[Zip] parasite"
    );

    // PDF + DCM -> pure-Rust PDF[DCM] parasite (DCM precav_s=128 >= PDF parasite_o) AND DCM[PDF]
    let res = run_mitra(load_input("pdf.pdf"), load_input("dicom.dcm"), &opts).unwrap();
    assert!(
        res.iter()
            .any(|r| r.kind == LayoutKind::Parasite && r.host_type == "PDF" && r.guest_type == "DCM"),
        "expected pure-Rust PDF[DCM] parasite"
    );
    assert!(
        res.iter()
            .any(|r| r.kind == LayoutKind::Parasite && r.host_type == "DCM" && r.guest_type == "PDF"),
        "expected DCM[PDF] parasite"
    );
}

#[test]
fn test_overlap_and_pe_reverse_overlap() {
    let mut opts = dry_opts();
    opts.overlap = true;

    // JPG + BMP -> Overlap with JpegOver4 (4-byte overlap!)
    let res = run_mitra(load_input("jpg.jpg"), load_input("bmp.bmp"), &opts).unwrap();
    let ov = res
        .iter()
        .find(|r| r.kind == LayoutKind::Overlap)
        .expect("expected JPG[BMP] overlap");
    assert!(ov.result.filename.contains("{424D"), "expected BMP magic in overlap");

    // WASM + PE64 -> OverlapPE (previously buggy in mitra.py!)
    let res = run_mitra(load_input("wasm.wasm"), load_input("pe64.exe"), &opts).unwrap();
    assert!(
        res.iter().any(|r| r.kind == LayoutKind::OverlapPe),
        "expected WASM[PE] OverlapPE"
    );

    // BPG + PE64 -> OverlapPE (previously buggy in mitra.py!)
    let res = run_mitra(load_input("bpg.bpg"), load_input("pe64.exe"), &opts).unwrap();
    assert!(
        res.iter().any(|r| r.kind == LayoutKind::OverlapPe),
        "expected BPG[PE] OverlapPE"
    );
}

#[test]
fn test_all_parasite_hosts_accept_zip_or_blob() {
    // Every parasite-capable host format should cleanly parasitize a small ZIP (or PDF for Zip host)
    let hosts = [
        "archive.ar",
        "binary.cpio",
        "bmp.bmp",
        "bpg.bpg",
        "cab.cab",
        "dicom.dcm",
        "elf.elf",
        "elf64.elf",
        "flac.flac",
        "flv.flv",
        "gif89.gif",
        "gzip.gz",
        "icc.icc",
        "ico.ico",
        "id3v2.mp3",
        "ilda.ilda",
        "java.class",
        "jp2.jp2",
        "jpg.jpg",
        "matroska.mkv",
        "mp4.mp4",
        "nes.nes",
        "pcap.pcap",
        "pcapng.pcapng",
        "pdf.pdf",
        "pe32.exe",
        "pe64.exe",
        "photoshop.psd",
        "png.png",
        "rich.rtf",
        "riff.wav",
        "rifx.wav",
        "tar.tar",
        "tiff-be.tif",
        "tiff-le.tif",
        "tiny.flac",
        "vorbis.ogg",
        "wad.wad",
        "wasm.wasm",
        "webm.webm",
        "zip.zip",
        "zstandard.zst",
    ];

    let opts = dry_opts();
    for host in hosts {
        let guest = if host == "zip.zip" { "pdf.pdf" } else { "zip.zip" };
        let res = run_mitra(load_input(host), load_input(guest), &opts)
            .unwrap_or_else(|e| panic!("failed on host {} + {}: {}", host, guest, e));
        assert!(
            res.iter().any(|r| r.kind == LayoutKind::Parasite),
            "host {} did not produce a Parasite polyglot with {} (got: {:?})",
            host,
            guest,
            res.iter().map(|r| r.kind).collect::<Vec<_>>()
        );
    }

    // Also test PostScript with balanced-parens blob
    let mut ps_opts = dry_opts();
    ps_opts.force_blob = true;
    let balanced = InputFile::from_bytes("balanced.bin", b"hello (world) 1234".to_vec());
    let res = run_mitra(load_input("postscript.ps"), balanced, &ps_opts).unwrap();
    assert!(res.iter().any(|r| r.kind == LayoutKind::Parasite));
}

#[test]
fn test_chunked_large_payload_in_bounded_formats() {
    // 100 KiB payload exceeds single-chunk limits of GIF (255 B), JPG (64 KiB), OGG (65 KiB)
    let payload_100k = vec![0x42u8; 100 * 1024];
    let mut opts = dry_opts();
    opts.force_blob = true;
    opts.chunked = true;

    for host in ["gif89.gif", "jpg.jpg", "vorbis.ogg", "rich.rtf", "binary.cpio"] {
        let guest = InputFile::from_bytes("big.bin", payload_100k.clone());
        let res = run_mitra(load_input(host), guest, &opts).unwrap();
        let par = res
            .iter()
            .find(|r| r.kind == LayoutKind::Parasite)
            .unwrap_or_else(|| panic!("expected Parasite for {} with 100 KiB payload", host));
        assert!(par.result.total_len > 100 * 1024);
    }
}

/// Helper: run `parasitize_slice` directly on a host + virtually padded >4 GiB guest
/// and verify the resulting `Plan` structural headers WITHOUT allocating 4 GiB of RAM!
fn build_plan_for_virtual_size(host: InputFile, guest_size: u64, chunked: bool) -> Plan {
    let mut guest = InputFile::from_bytes("huge.bin", vec![0x41u8; 64]);
    guest.set_min_pad(guest_size, 0x41);

    let host_arc = Arc::new(host);
    let guest_arc = Arc::new(guest);
    let fmt = detect_format(&host_arc).unwrap().unwrap();
    let blob = BlobParser::new();

    let mut sources = Sources::new();
    let hid: SourceId = sources.add(Arc::clone(&host_arc));
    let gid: SourceId = sources.add(Arc::clone(&guest_arc));

    let opts = BuildOptions {
        no_file: true,
        force_blob: true,
        chunked,
        ..Default::default()
    };

    fmt.parasitize_slice(
        &host_arc,
        hid,
        &guest_arc,
        gid,
        &blob,
        &sources,
        &opts,
        0,
        guest_arc.len(),
    )
    .unwrap()
    .expect("expected 64-bit Plan to succeed")
}

#[test]
fn test_64bit_over_4gib_mp4_free_and_co64_upgrade() {
    const OVER_4G: u64 = 4_400_000_000; // ~4.10 GiB
    let plan = build_plan_for_virtual_size(load_input("mp4.mp4"), OVER_4G, false);
    assert!(plan.total_len() > OVER_4G);

    // Verify first segment is 16-byte 64-bit extended `free` box: [0,0,0,1] + "free" + be64(OVER_4G + 16)
    let first = match &plan.segments[0] {
        mitra_rs::io::Segment::Bytes(b) => b,
        other => panic!("expected Bytes header, got {:?}", other),
    };
    assert_eq!(first.len(), 16);
    assert_eq!(&first[0..4], &1u32.to_be_bytes());
    assert_eq!(&first[4..8], b"free");
    assert_eq!(&first[8..16], &(OVER_4G + 16).to_be_bytes());

    // Verify `stco` was automatically upgraded to `co64`!
    let has_co64 = plan.segments.iter().any(|s| match s {
        mitra_rs::io::Segment::Bytes(b) => find_subslice(b, b"co64").is_some(),
        _ => false,
    });
    assert!(has_co64, "MP4 > 4 GiB must automatically upgrade stco -> co64");
}

#[test]
fn test_64bit_over_4gib_jp2_ebml_elf64_wasm_bpg_pdf_png_zstd() {
    const OVER_4G: u64 = 4_400_000_000; // ~4.10 GiB

    // JP2 64-bit extended `free` box
    let jp2 = build_plan_for_virtual_size(load_input("jp2.jp2"), OVER_4G, false);
    assert!(jp2.total_len() > OVER_4G);

    // EBML 8-byte VINT (up to 72 PiB!)
    let ebml = build_plan_for_virtual_size(load_input("matroska.mkv"), OVER_4G, false);
    assert!(ebml.total_len() > OVER_4G);
    // Segment 1 is the new 8-byte EBML size VINT (starts with 0x01)
    if let mitra_rs::io::Segment::Bytes(b) = &ebml.segments[1] {
        assert_eq!(b.len(), 8, "EBML must upgrade to 8-byte VINT above 256 MiB");
        assert_eq!(b[0], 0x01);
    } else {
        panic!("expected 8-byte EBML VINT bytes");
    }

    // ELF64 > 4 GiB
    let elf64 = build_plan_for_virtual_size(load_input("elf64.elf"), OVER_4G, false);
    assert!(elf64.total_len() > OVER_4G);

    // WASM 64-bit LEB128 (computed in O(1) RAM!)
    let wasm = build_plan_for_virtual_size(load_input("wasm.wasm"), OVER_4G, false);
    assert!(wasm.total_len() > OVER_4G);

    // BPG 64-bit ue7 (computed in O(1) RAM!)
    let bpg = build_plan_for_virtual_size(load_input("bpg.bpg"), OVER_4G, false);
    assert!(bpg.total_len() > OVER_4G);

    // PDF 10-digit xref (> 4 GiB, up to ~9.3 GiB!)
    let pdf = build_plan_for_virtual_size(load_input("pdf.pdf"), OVER_4G, false);
    assert!(pdf.total_len() > OVER_4G);

    // PNG chunked (> 4 GiB across multiple cOMM chunks!)
    let png = build_plan_for_virtual_size(load_input("png.png"), OVER_4G, true);
    assert!(png.total_len() > OVER_4G);

    // ZSTD multi-frame skippable (> 4 GiB!)
    let zst = build_plan_for_virtual_size(load_input("zstandard.zst"), OVER_4G, true);
    assert!(zst.total_len() > OVER_4G);

    // AR (10-digit decimal up to 9.3 GiB!)
    let ar = build_plan_for_virtual_size(load_input("archive.ar"), OVER_4G, false);
    assert!(ar.total_len() > OVER_4G);
}

#[test]
fn test_64bit_over_8gib_gnu_tar_base256() {
    const OVER_8G: u64 = 9_000_000_000; // > 8 GiB exceeds 11-digit octal!
    let tar = build_plan_for_virtual_size(load_input("tar.tar"), OVER_8G, false);
    assert!(tar.total_len() > OVER_8G);
    if let mitra_rs::io::Segment::Bytes(hdr) = &tar.segments[0] {
        assert_eq!(hdr.len(), 512);
        assert_eq!(hdr[0x7c], 0x80, "TAR > 8 GiB must use GNU base-256 0x80 prefix");
    } else {
        panic!("expected 512-byte TAR header");
    }
}

#[test]
fn test_64bit_bigtiff_over_4gib() {
    const OVER_4G: u64 = 4_400_000_000;
    // Synthesize a valid minimal little-endian BigTIFF (magic II\x2b\x00, offset_size=8, IFD at offset 16)
    let mut bt = Vec::new();
    bt.extend_from_slice(b"II\x2b\x00"); // BigTIFF LE magic
    bt.extend_from_slice(&8u16.to_le_bytes()); // bytesize of offsets = 8
    bt.extend_from_slice(&0u16.to_le_bytes()); // reserved
    bt.extend_from_slice(&16u64.to_le_bytes()); // first IFD offset = 16
    // IFD at offset 16: 1 entry (StripOffsets, tag=273, type=LONG8=16, count=1, val=52)
    bt.extend_from_slice(&1u64.to_le_bytes());
    bt.extend_from_slice(&273u16.to_le_bytes()); // tag StripOffsets
    bt.extend_from_slice(&16u16.to_le_bytes()); // type LONG8
    bt.extend_from_slice(&1u64.to_le_bytes()); // count
    bt.extend_from_slice(&52u64.to_le_bytes()); // strip offset
    bt.extend_from_slice(&0u64.to_le_bytes()); // next IFD = 0
    bt.extend_from_slice(b"PIXELDATA"); // offset 52

    let host = InputFile::from_bytes("big.tif", bt);
    let plan = build_plan_for_virtual_size(host, OVER_4G, false);
    assert!(plan.total_len() > OVER_4G);
}
