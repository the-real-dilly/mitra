//! `mocky` CLI — streaming polymock generator in Rust.
//! Inserts mock file signatures into a valid host file while preserving its validity,
//! streaming the host payload in O(1) memory even for multi-gigabyte input files!

use mitra_rs::format::{BuildOptions, FormatParser};
use mitra_rs::io::{ChunkPayload, InputFile, Plan, Segment, SourceId, Sources, STREAM_BUF_SIZE};
use mitra_rs::parsers::blob::BlobParser;
use mitra_rs::parsers::detect_format;
use mitra_rs::sigs::{find_mock, fix_tar_checksum_hdr, get_mocks, MockSig, MOCKS};
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;

enum Mode {
    Single(String),
    All,
    Combined,
}

fn print_help() {
    println!(
        "mocky v{} — Streaming binary polymock generator (Rust edition)

USAGE:
    mocky [OPTIONS] <-t TYPE | -a | -c> <file>

OPTIONS:
    -o, --outdir <DIR>      Output directory
    -f, --force             Force unknown file as raw binary blob
    -m, --maxoffset <N>     Maximum mock signature offset (default: 0x200)
    -t, --mocktype <NAME>   Inject a specific mock signature
    -a, --all               Try all mock types independently
    -c, --combined          Pack as many mock signatures as fit into a single file
    -h, --help              Show this help",
        mitra_rs::VERSION
    );
}

fn parse_u64_auto(s: &str) -> Option<u64> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

/// Write a `Plan` directly to `path`, applying TAR header checksum fixup to the first 512 bytes
/// in O(1) memory (streaming the remaining gigabytes verbatim!).
fn write_plan_with_tarsum(plan: &Plan, sources: &Sources, out_path: &Path) -> io::Result<()> {
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let file = File::create(out_path)?;
    let mut writer = BufWriter::with_capacity(STREAM_BUF_SIZE, file);

    let mut hdr_buf = Vec::with_capacity(512);
    let mut hdr_flushed = false;

    plan.stream_to(sources, |chunk| {
        if hdr_flushed {
            return writer.write_all(chunk);
        }
        let need = 512 - hdr_buf.len();
        let take = need.min(chunk.len());
        hdr_buf.extend_from_slice(&chunk[..take]);
        if hdr_buf.len() == 512 {
            fix_tar_checksum_hdr(&mut hdr_buf);
            writer.write_all(&hdr_buf)?;
            hdr_flushed = true;
            if take < chunk.len() {
                writer.write_all(&chunk[take..])?;
            }
        }
        Ok(())
    })?;

    if !hdr_flushed && !hdr_buf.is_empty() {
        writer.write_all(&hdr_buf)?;
    }
    writer.flush()
}

fn out_path_for(out_dir: &Path, filename: &str) -> PathBuf {
    if out_dir.as_os_str().is_empty() {
        PathBuf::from(filename)
    } else {
        out_dir.join(filename)
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut out_dir = PathBuf::new();
    let mut force = false;
    let mut max_offset: usize = 0x200;
    let mut mode: Option<Mode> = None;
    let mut file_arg: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return;
            }
            "-o" | "--outdir" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("ERROR: -o/--outdir requires a directory");
                    process::exit(2);
                }
                out_dir = PathBuf::from(&args[i]);
            }
            "-f" | "--force" => force = true,
            "-m" | "--maxoffset" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("ERROR: -m/--maxoffset requires an integer");
                    process::exit(2);
                }
                max_offset = parse_u64_auto(&args[i]).unwrap_or_else(|| {
                    eprintln!("ERROR: invalid --maxoffset '{}'", args[i]);
                    process::exit(2);
                }) as usize;
            }
            "-t" | "--mocktype" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("ERROR: -t/--mocktype requires a signature name");
                    process::exit(2);
                }
                mode = Some(Mode::Single(args[i].clone()));
            }
            "-a" | "--all" => mode = Some(Mode::All),
            "-c" | "--combined" => mode = Some(Mode::Combined),
            flag if flag.starts_with('-') => {
                eprintln!("ERROR: unknown flag '{}'", flag);
                process::exit(2);
            }
            pos => file_arg = Some(pos.to_string()),
        }
        i += 1;
    }

    let Some(file_path) = file_arg else {
        eprintln!("ERROR: missing input <file>\nRun `mocky --help` for usage.");
        process::exit(2);
    };
    let Some(mode) = mode else {
        eprintln!("ERROR: one of -t, -a, or -c is required\nRun `mocky --help` for usage.");
        process::exit(2);
    };

    let host = Arc::new(InputFile::open(&file_path).unwrap_or_else(|e| {
        eprintln!("ERROR: cannot open '{}': {}", file_path, e);
        process::exit(1);
    }));
    let base_name = host.name().to_string();

    let ftype: Box<dyn FormatParser> = match detect_format(&host) {
        Ok(Some(p)) => p,
        Ok(None) if force => Box::new(BlobParser::new()),
        Ok(None) => {
            println!("No file type found in '{}'", base_name);
            return;
        }
        Err(e) => {
            eprintln!("ERROR: {}", e);
            process::exit(1);
        }
    };

    if let Mode::Single(ref name) = mode {
        if find_mock(name).is_none() {
            let mut names: Vec<&str> = MOCKS.iter().map(|m| m.name).collect();
            names.sort_unstable();
            println!("ERROR: Mock type '{}' not found in list:\n  {}", name, names.join(" "));
            return;
        }
    }

    let m = ftype.meta();
    println!("Filetype: {}", m.desc);

    let opts = BuildOptions::default();
    let blob_fmt = BlobParser::new();

    match mode {
        Mode::Combined => {
            let mut sigs_c: Vec<&'static str> = Vec::new();
            let mut sigs_p: Vec<&'static str> = Vec::new();
            let mut sources = Sources::new();
            let host_id = sources.add(Arc::clone(&host));

            // 1. Pre-cavity combined mocks
            let mut working_plan: Option<Plan> = None;
            if m.precav_s > 0 {
                let cav_len = m.precav_s.min(host.len()) as usize;
                let (mut cav, sc) = get_mocks(0, cav_len);
                if !sc.is_empty() {
                    cav.resize(cav_len, 0);
                    println!("Cavity-combined sig(s): {}", sc.join(" / "));
                    sigs_c = sc;
                    let mut segs = vec![Segment::Bytes(cav)];
                    if (cav_len as u64) < host.len() {
                        segs.push(Segment::FileSlice {
                            source: host_id,
                            offset: cav_len as u64,
                            len: host.len() - cav_len as u64,
                        });
                    }
                    working_plan = Some(Plan::new(segs, vec![]));
                }
            }

            // 2. Parasite combined mocks
            if m.b_parasite {
                if let Ok(Some(cut)) = ftype.cut(&host) {
                    let start = (cut + m.prewrap) as usize;
                    let max_par = m
                        .parasite_s
                        .min((max_offset as u64).saturating_sub(m.parasite_o.unwrap_or(start as u64)))
                        as usize;
                    if max_par > 0 {
                        let (par_bytes, sp) = get_mocks(start, max_par);
                        if !par_bytes.is_empty() {
                            let par_file = Arc::new(InputFile::from_bytes("mock.bin", par_bytes));
                            let mut p_sources = Sources::new();
                            let h_id = p_sources.add(Arc::clone(&host));
                            let p_id = p_sources.add(Arc::clone(&par_file));
                            if let Ok(Some(mut plan)) = ftype.parasitize_slice(
                                &host,
                                h_id,
                                &par_file,
                                p_id,
                                &blob_fmt,
                                &p_sources,
                                &opts,
                                0,
                                par_file.len(),
                            ) {
                                // If cavity was also applied, patch the leading cavity bytes in the plan
                                if !sigs_c.is_empty() && m.precav_s > 0 {
                                    let cav_len = m.precav_s.min(host.len()) as usize;
                                    let (mut cav, _) = get_mocks(0, cav_len);
                                    cav.resize(cav_len, 0);
                                    // Replace the leading `cav_len` bytes of plan
                                    let mut new_segs = vec![Segment::Bytes(cav)];
                                    let mut skip = cav_len as u64;
                                    for seg in plan.segments.drain(..) {
                                        let sl = seg.len();
                                        if skip >= sl {
                                            skip -= sl;
                                        } else if skip > 0 {
                                            match seg {
                                                Segment::FileSlice { source, offset, len } => {
                                                    new_segs.push(Segment::FileSlice {
                                                        source,
                                                        offset: offset + skip,
                                                        len: len - skip,
                                                    });
                                                }
                                                Segment::Bytes(b) => {
                                                    new_segs.push(Segment::Bytes(b[skip as usize..].to_vec()));
                                                }
                                                other => new_segs.push(other),
                                            }
                                            skip = 0;
                                        } else {
                                            new_segs.push(seg);
                                        }
                                    }
                                    plan.segments = new_segs;
                                }
                                println!("Parasite-combined sig(s): {}", sp.join(" / "));
                                sigs_p = sp;
                                sources = p_sources;
                                working_plan = Some(plan);
                            }
                        }
                    }
                }
            }

            if !sigs_c.is_empty() || !sigs_p.is_empty() {
                if let Some(plan) = working_plan {
                    let fn_out = format!("mA-{}", base_name);
                    println!("> Combined Mock: {}", fn_out);
                    let path = out_path_for(&out_dir, &fn_out);
                    if let Err(e) = write_plan_with_tarsum(&plan, &sources, &path) {
                        eprintln!("ERROR writing '{}': {}", path.display(), e);
                        process::exit(1);
                    }
                }
            }
        }

        Mode::Single(_) | Mode::All => {
            let filter_name = match &mode {
                Mode::Single(s) => Some(s.as_str()),
                _ => None,
            };

            for mock in MOCKS {
                if let Some(target) = filter_name {
                    if mock.name != target {
                        continue;
                    }
                }
                if mock.offset > max_offset {
                    continue;
                }
                run_single_mock(&host, ftype.as_ref(), &blob_fmt, mock, &base_name, &out_dir, &opts);
            }
        }
    }
}

fn run_single_mock(
    host: &Arc<InputFile>,
    ftype: &dyn FormatParser,
    blob_fmt: &BlobParser,
    mock: &MockSig,
    base_name: &str,
    out_dir: &Path,
    opts: &BuildOptions,
) {
    let m = ftype.meta();
    let sig_o = mock.offset as u64;
    let sig_l = mock.bytes.len() as u64;

    // 1. Pre-cavity mock
    if m.precav_s > 0 && sig_o + sig_l <= m.precav_s && sig_o + sig_l <= host.len() {
        let mut sources = Sources::new();
        let host_id = sources.add(Arc::clone(host));
        let mut segs = Vec::new();
        if sig_o > 0 {
            segs.push(Segment::Fill { byte: 0, len: sig_o });
        }
        segs.push(Segment::Bytes(mock.bytes.to_vec()));
        if sig_o + sig_l < host.len() {
            segs.push(Segment::FileSlice {
                source: host_id,
                offset: sig_o + sig_l,
                len: host.len() - (sig_o + sig_l),
            });
        }
        let fn_out = format!("mC-{}.{}", base_name, mock.name);
        println!("> Cavity Mock: {}", fn_out);
        let _ = write_plan_with_tarsum(&Plan::new(segs, vec![]), &sources, &out_path_for(out_dir, &fn_out));
    }

    // 2. Parasite mock
    if m.b_parasite {
        if let Some(po) = m.parasite_o {
            if po <= sig_o && sig_l <= m.parasite_s {
                let pad_before = sig_o - po;
                if pad_before + sig_l <= m.parasite_s {
                    let mut par = vec![0u8; pad_before as usize];
                    par.extend_from_slice(mock.bytes);
                    let par_file = Arc::new(InputFile::from_bytes("mock.bin", par));
                    let mut sources = Sources::new();
                    let h_id: SourceId = sources.add(Arc::clone(host));
                    let p_id: SourceId = sources.add(Arc::clone(&par_file));
                    if let Ok(Some(plan)) = ftype.parasitize_slice(
                        host,
                        h_id,
                        &par_file,
                        p_id,
                        blob_fmt,
                        &sources,
                        opts,
                        0,
                        par_file.len(),
                    ) {
                        let fn_out = format!("mP-{}.{}", base_name, mock.name);
                        println!("> Parasite Mock: {}", fn_out);
                        let _ = write_plan_with_tarsum(&plan, &sources, &out_path_for(out_dir, &fn_out));
                    }
                }
            }
        }
    }

    // 3. Stack (append) mock
    if m.b_app_data && host.len() <= sig_o {
        let mut sources = Sources::new();
        let host_id = sources.add(Arc::clone(host));
        let mut segs = vec![Segment::FileSlice {
            source: host_id,
            offset: 0,
            len: host.len(),
        }];
        let pad = sig_o - host.len();
        if pad > 0 {
            segs.push(Segment::Fill { byte: 0, len: pad });
        }
        segs.push(Segment::Bytes(mock.bytes.to_vec()));
        let fn_out = format!("mS-{}.{}", base_name, mock.name);
        println!("> Stack Mock: {}", fn_out);
        let _ = write_plan_with_tarsum(&Plan::new(segs, vec![]), &sources, &out_path_for(out_dir, &fn_out));
    }

    // 4. Wrappend mock (for formats with !b_app_data that can wrap at EOF)
    if !m.b_app_data && m.b_parasite && host.len() + m.prewrap <= sig_o {
        let pad_before = sig_o - host.len() - m.prewrap;
        if pad_before + sig_l <= m.parasite_s {
            let mut par = vec![0u8; pad_before as usize];
            par.extend_from_slice(mock.bytes);
            let mut sources = Sources::new();
            let host_id = sources.add(Arc::clone(host));
            let payload = ChunkPayload {
                prefix: par,
                slice: None,
                suffix: Vec::new(),
                trailing_zeros: 0,
            };
            if let Ok(Some(wrapped)) = ftype.wrap_payload(payload, &sources, false) {
                let mut segs = vec![Segment::FileSlice {
                    source: host_id,
                    offset: 0,
                    len: host.len(),
                }];
                segs.extend(wrapped);
                let fn_out = format!("mW-{}.{}", base_name, mock.name);
                println!("> Wrappended Mock: {}", fn_out);
                let _ = write_plan_with_tarsum(&Plan::new(segs, vec![]), &sources, &out_path_for(out_dir, &fn_out));
            }
        }
    }
}
