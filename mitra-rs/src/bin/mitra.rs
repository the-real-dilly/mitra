//! `mitra` CLI — streaming 64-bit polyglot generator in Rust.

use mitra_rs::format::BuildOptions;
use mitra_rs::io::InputFile;
use mitra_rs::parsers::{detect_all_formats, detect_format, SUPPORTED_FORMATS};
use mitra_rs::run_mitra;
use std::path::PathBuf;
use std::process;

macro_rules! say {
    ($json:expr, $($arg:tt)*) => {
        if $json { eprintln!($($arg)*) } else { println!($($arg)*) }
    };
}

fn json_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn print_help() {
    println!(
        "mitra-rs v{} — Streaming 64-bit binary polyglot generator (improved Mitra in Rust)

USAGE:
    mitra [OPTIONS] <file1> <file2>
    mitra --list-formats
    mitra --inspect <file>

ARGS:
    <file1>                 First 'top' input file
    <file2>                 Second 'bottom' input file

OPTIONS:
    -v, --version           Print version information
    -h, --help              Print help information
        --verbose           Verbose diagnostic output
    -n, --nofile            Dry-run: compute layouts and hashes without writing files
    -f, --force             Treat unknown file2 as raw binary blob (BIN)
    -o, --outdir <DIR>      Directory where generated polyglots are written
    -r, --reverse           Also try with <file2> <file1> in reverse order
        --overlap           Generate near-polyglots with overlapping headers
        --overlap-threshold <N>
                            Max overlapping bytes for --overlap (default: 6)
        --jpeg-over <4|5|6> JPEG overlap byte count optimization (default: 4)
    -s, --split             Split polyglots into separate crypto-polyglot payload files
        --splitdir <DIR>    Directory for split payload files
        --pad <KB>          Virtually pad inputs to at least <KB> KiB (O(1) RAM)
        --aesgcm            Align parasite outputs to 16-byte AES-GCM block boundary
        --chunked           Allow multi-chunk wrapping (GIF/JPG/PNG/OGG/FLAC/ZST/ID3v2)
        --list-formats      List all supported formats and size capabilities
        --progress          Show live progress bar + ETA on stderr (auto on a TTY)
        --no-progress       Never show the progress bar
        --verify            Verify every generated polyglot after writing
        --verify-file <F>   Verify an existing polyglot (uses Mitra filename as hint)
        --layouts <LIST>    Only build these layouts, comma-separated: S,C,P,Z,O,OR
        --json              Print a JSON array of generated polyglots on stdout
        --backends          Show CRC-32 / SHA-256 hardware backends in use
        --inspect <FILE>    Inspect a file's detected format and polyglot capacities",
        mitra_rs::VERSION
    );
}

fn format_size(bytes: u64) -> String {
    if bytes == u64::MAX || bytes >= (1u64 << 60) {
        "unlimited (64-bit)".to_string()
    } else if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GiB (0x{:X})", bytes as f64 / (1024.0 * 1024.0 * 1024.0), bytes)
    } else if bytes >= 1024 * 1024 {
        format!("{:.2} MiB (0x{:X})", bytes as f64 / (1024.0 * 1024.0), bytes)
    } else if bytes >= 1024 {
        format!("{:.2} KiB (0x{:X})", bytes as f64 / 1024.0, bytes)
    } else {
        format!("{} B (0x{:X})", bytes, bytes)
    }
}

fn inspect_file(path: &str) {
    let file = match InputFile::open(path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("ERROR: cannot open '{}': {}", path, e);
            process::exit(1);
        }
    };
    println!("File: {}", path);
    println!("Size: {}", format_size(file.len()));

    let all = match detect_all_formats(&file) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: inspection failed: {}", e);
            process::exit(1);
        }
    };
    if all.is_empty() {
        println!("Format: Unknown (use -f to treat as binary blob)");
        return;
    }

    for p in all {
        let m = p.meta();
        println!("---");
        println!("Type:          {} ({})", m.short_type, m.desc);
        println!("Start offset:  max {}", format_size(m.start_o));
        println!("Appended data: {} (wrappend: {})", m.b_app_data, m.has_wrappend);
        println!("Pre-cavity:    {}", format_size(m.precav_s));
        println!("Parasite:      {}", m.b_parasite);
        if m.b_parasite {
            if let Some(c) = m.cut {
                println!("  Cut offset:       0x{:X}", c);
            }
            if let Some(po) = m.parasite_o {
                println!("  Min parasite off: 0x{:X}", po);
            }
            println!("  Contiguous max:   {}", format_size(m.parasite_s));
            if m.chunked_parasite_s > m.parasite_s {
                println!("  Chunked max:      {}", format_size(m.chunked_parasite_s));
            }
        }
        println!("Zipper:        {}", m.b_zipper);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut opts = BuildOptions::default();
    let mut positional: Vec<String> = Vec::new();
    let mut progress_flag: Option<bool> = None;
    let mut json_out = false;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return;
            }
            "-v" | "--version" => {
                println!("mitra-rs v{} (Streaming 64-bit Rust edition)", mitra_rs::VERSION);
                return;
            }
            "--backends" => {
                println!("CRC-32:  {}", mitra_rs::crypto::Crc32::backend_name());
                println!("SHA-256: {}", mitra_rs::crypto::Sha256::backend_name());
                return;
            }
            "--verify-file" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("ERROR: --verify-file requires a path");
                    process::exit(2);
                }
                let p = PathBuf::from(&args[i]);
                let hint = mitra_rs::verify::parse_filename_hint(&p);
                match mitra_rs::verify::verify_file(&p, hint) {
                    Ok(r) => {
                        r.print();
                        process::exit(if r.ok() { 0 } else { 1 });
                    }
                    Err(e) => {
                        eprintln!("ERROR: {}", e);
                        process::exit(1);
                    }
                }
            }
            "--layouts" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("ERROR: --layouts requires a list like S,P,Z");
                    process::exit(2);
                }
                for l in args[i].split(',').map(|x| x.trim().to_uppercase()).filter(|x| !x.is_empty()) {
                    if !matches!(l.as_str(), "S" | "C" | "P" | "Z" | "O" | "OR") {
                        eprintln!("ERROR: unknown layout '{}' (use S,C,P,Z,O,OR)", l);
                        process::exit(2);
                    }
                    opts.layouts.push(l);
                }
            }
            "--json" => json_out = true,
            "--progress" => progress_flag = Some(true),
            "--no-progress" => progress_flag = Some(false),
            "--verify" => opts.verify = true,
            "--list-formats" => {
                use std::io::Write;
                let mut out = std::io::stdout().lock();
                let _ = writeln!(out, "{:<10} {:<30} {}", "TYPE", "DESCRIPTION", "LARGE-FILE CAPABILITY");
                let _ = writeln!(out, "{}", "-".repeat(80));
                for (t, d, cap) in SUPPORTED_FORMATS {
                    if writeln!(out, "{:<10} {:<30} {}", t, d, cap).is_err() {
                        return;
                    }
                }
                let _ = writeln!(out, "\nTotal formats: {}", SUPPORTED_FORMATS.len());
                return;
            }
            "--inspect" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("ERROR: --inspect requires a file path");
                    process::exit(2);
                }
                inspect_file(&args[i]);
                return;
            }
            "--verbose" => opts.verbose = true,
            "-n" | "--nofile" => opts.no_file = true,
            "-f" | "--force" => opts.force_blob = true,
            "-r" | "--reverse" => opts.reverse = true,
            "-s" | "--split" => opts.split = true,
            "--overlap" => opts.overlap = true,
            "--aesgcm" => opts.aes_gcm = true,
            "--chunked" => opts.chunked = true,
            "-o" | "--outdir" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("ERROR: -o/--outdir requires a directory");
                    process::exit(2);
                }
                opts.out_dir = PathBuf::from(&args[i]);
            }
            "--splitdir" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("ERROR: --splitdir requires a directory");
                    process::exit(2);
                }
                opts.split_dir = PathBuf::from(&args[i]);
            }
            "--pad" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("ERROR: --pad requires a number of KiB");
                    process::exit(2);
                }
                let kb: u64 = args[i].parse().unwrap_or_else(|_| {
                    eprintln!("ERROR: invalid --pad value '{}'", args[i]);
                    process::exit(2);
                });
                opts.pad_bytes = kb.saturating_mul(1024);
            }
            "--overlap-threshold" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("ERROR: --overlap-threshold requires an integer");
                    process::exit(2);
                }
                opts.overlap_threshold = args[i].parse().unwrap_or_else(|_| {
                    eprintln!("ERROR: invalid --overlap-threshold '{}'", args[i]);
                    process::exit(2);
                });
            }
            "--jpeg-over" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("ERROR: --jpeg-over requires 4, 5, or 6");
                    process::exit(2);
                }
                let v: u8 = args[i].parse().unwrap_or(0);
                if !matches!(v, 4 | 5 | 6) {
                    eprintln!("ERROR: --jpeg-over must be 4, 5, or 6");
                    process::exit(2);
                }
                opts.jpeg_overlap_bytes = v;
            }
            flag if flag.starts_with('-') && flag != "-" => {
                eprintln!("ERROR: unknown option '{}'\nRun `mitra --help` for usage.", flag);
                process::exit(2);
            }
            pos => positional.push(pos.to_string()),
        }
        i += 1;
    }

    {
        use std::io::IsTerminal;
        opts.progress = progress_flag.unwrap_or_else(|| std::io::stderr().is_terminal());
    }

    if positional.len() != 2 {
        eprintln!("ERROR: expected <file1> <file2>\nRun `mitra --help` for usage.");
        process::exit(2);
    }

    let fn1 = &positional[0];
    let fn2 = &positional[1];

    let f1 = InputFile::open(fn1).unwrap_or_else(|e| {
        eprintln!("ERROR: cannot open '{}': {}", fn1, e);
        process::exit(1);
    });
    let f2 = InputFile::open(fn2).unwrap_or_else(|e| {
        eprintln!("ERROR: cannot open '{}': {}", fn2, e);
        process::exit(1);
    });

    say!(json_out, "{}", fn1);
    match detect_format(&f1) {
        Ok(Some(p)) => say!(json_out, "File 1: {} ({})", p.meta().desc, format_size(f1.len())),
        Ok(None) => {
            say!(json_out, "ERROR: Unknown type file 1 - aborting.");
            process::exit(1);
        }
        Err(e) => {
            eprintln!("ERROR: failed reading file 1: {}", e);
            process::exit(1);
        }
    }

    say!(json_out, "{}", fn2);
    match detect_format(&f2) {
        Ok(Some(p)) => say!(json_out, "File 2: {} ({})", p.meta().desc, format_size(f2.len())),
        Ok(None) if opts.force_blob => {
            say!(json_out, "File 2: binary blob ({})", format_size(f2.len()));
        }
        Ok(None) => {
            say!(json_out, "ERROR: Unknown type file 2 (try -f ?) - aborting.");
            process::exit(1);
        }
        Err(e) => {
            eprintln!("ERROR: failed reading file 2: {}", e);
            process::exit(1);
        }
    }
    say!(json_out, "");

    match run_mitra(f1, f2, &opts) {
        Ok(results) => {
            if opts.verify && !opts.no_file {
                let mut failed = 0;
                for r in &results {
                    if let Some(path) = &r.result.path {
                        let hint = mitra_rs::verify::parse_filename_hint(path);
                        match mitra_rs::verify::verify_file(path, hint) {
                            Ok(rep) => {
                                if !rep.ok() {
                                    failed += 1;
                                    rep.print();
                                } else {
                                    say!(json_out, "VERIFY PASS {}", r.result.filename);
                                }
                            }
                            Err(e) => {
                                failed += 1;
                                eprintln!("VERIFY ERROR {}: {}", r.result.filename, e);
                            }
                        }
                    }
                }
                if failed > 0 {
                    eprintln!("ERROR: {} polyglot(s) failed verification", failed);
                    process::exit(3);
                }
            }
            if json_out {
                let items: Vec<String> = results
                    .iter()
                    .map(|r| {
                        format!(
                            "{{\"layout\":{},\"host\":{},\"guest\":{},\"filename\":{},\"path\":{},\"size\":{},\"sha256_prefix\":{}}}",
                            json_str(&format!("{:?}", r.kind)),
                            json_str(r.host_type),
                            json_str(r.guest_type),
                            json_str(&r.result.filename),
                            r.result.path.as_ref().map_or("null".to_string(), |p| json_str(&p.to_string_lossy())),
                            r.result.total_len,
                            json_str(&r.result.sha256_prefix)
                        )
                    })
                    .collect();
                println!("[{}]", items.join(","));
            }
            if opts.verbose {
                for r in &results {
                    say!(json_out, 
                        "> Wrote {} ({} bytes, sha256={})",
                        r.result.filename, r.result.total_len, r.result.sha256_prefix
                    );
                }
            }
        }
        Err(e) => {
            eprintln!("ERROR: {}", e);
            process::exit(1);
        }
    }
}
