#!/usr/bin/env python3
"""Batch polyglot builder for mitra-rs.

Layout expected:
    sources/
        png/  a.png b.png ...
        zip/  x.zip ...
        pdf/  ...
Every sub-folder is a "type". The script repeatedly picks two files from
DIFFERENT type folders, runs `mitra` on them and collects the outputs in one
folder. Input files are never reused: once a file has been part of a
successful pairing it is consumed (this is the default; --allow-reuse turns it
off). Failed pairs (e.g. same detected type, unknown type) consume nothing.

Usage:
    batch_polyglots.py SOURCES -o OUT [--seed N] [--verify] [--chunked] ...
"""
import argparse
import json
import random
import shutil
import subprocess
import sys
import tempfile
from itertools import combinations
from pathlib import Path


def default_mitra():
    here = Path(__file__).resolve().parent.parent
    for sub in ("release", "debug"):
        p = here / "target" / sub / "mitra"
        if p.exists():
            return str(p)
    return "mitra"


def classify(mitra, f):
    """Return the detected type token via `mitra --inspect`, or None if unknown."""
    try:
        r = subprocess.run([mitra, "--inspect", str(f)], capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return None
    for line in r.stdout.splitlines():
        if line.startswith("Type:"):
            return line.split(":", 1)[1].split("(")[0].strip()
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("sources", type=Path)
    ap.add_argument("-o", "--out", type=Path, default=Path("polyglots"))
    ap.add_argument("--mitra", default=default_mitra())
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--allow-reuse", action="store_true",
                    help="allow an input file to appear in several pairs (default: never reuse)")
    ap.add_argument("--max-pairs", type=int, default=0, help="stop after N successful pairs (0 = no limit)")
    ap.add_argument("--verify", action="store_true", help="pass --verify to mitra")
    ap.add_argument("--chunked", action="store_true")
    ap.add_argument("--force-blob", action="store_true", help="pass -f (treat unknown file 2 as a blob)")
    ap.add_argument("--extra", nargs=argparse.REMAINDER, default=[], help="extra args forwarded to mitra (last option)")
    ap.add_argument("--dry-run", action="store_true", help="only show planned pairs; do not run mitra")
    ap.add_argument("--show-skips", action="store_true", help="print pairs that produced nothing")
    ap.add_argument("--timeout", type=int, default=600)
    a = ap.parse_args()

    if not a.sources.is_dir():
        sys.exit(f"not a directory: {a.sources}")
    rng = random.Random(a.seed)

    types = {}
    for d in sorted(p for p in a.sources.iterdir() if p.is_dir()):
        files = sorted(f for f in d.iterdir() if f.is_file())
        if files:
            rng.shuffle(files)
            types[d.name] = files
    if len(types) < 2:
        sys.exit("need at least two non-empty type folders")

    # Pre-classify so unparseable files / identical detected types are never attempted.
    kind = {}
    for fs in types.values():
        for f in fs:
            kind[f] = classify(a.mitra, f)
    for t in list(types):
        types[t] = [f for f in types[t] if kind[f] or a.force_blob]
        if not types[t]:
            print(f"[warn] folder '{t}': no files with a recognised type (use --force-blob to allow)")
            del types[t]
    if len(types) < 2:
        sys.exit("need at least two type folders with recognised files")

    a.out.mkdir(parents=True, exist_ok=True)
    used = set()
    tried = set()
    manifest = []
    failures = []
    rounds = 0

    def candidates():
        pool = []
        for t1, t2 in combinations(types, 2):
            for f1 in types[t1]:
                if f1 in used and not a.allow_reuse:
                    continue
                for f2 in types[t2]:
                    if (f2 in used and not a.allow_reuse) or (f1, f2) in tried:
                        continue
                    pool.append((t1, f1, t2, f2))
        return pool

    def compatible(x, y):
        if kind[x] and kind[x] == kind[y]:
            return False
        return bool(kind[x] or kind[y])

    while True:
        if a.max_pairs and len(manifest) >= a.max_pairs:
            break
        # Prefer the types with the most remaining files so everything gets consumed.
        remaining = {t: [f for f in fs if a.allow_reuse or f not in used] for t, fs in types.items()}
        order = sorted((t for t in remaining if remaining[t]), key=lambda t: (-len(remaining[t]), rng.random()))
        pick = None
        for i, t1 in enumerate(order):
            for t2 in order[i + 1:]:
                opts = [(f1, f2) for f1 in remaining[t1] for f2 in remaining[t2]
                        if (f1, f2) not in tried and compatible(f1, f2)]
                if opts:
                    f1, f2 = rng.choice(opts)
                    pick = (t1, f1, t2, f2)
                    break
            if pick:
                break
        if not pick:
            break
        t1, f1, t2, f2 = pick
        if not kind[f1]:  # unknown goes second (blob)
            t1, f1, t2, f2 = t2, f2, t1, f1
        tried.add((f1, f2))
        rounds += 1
        if a.dry_run:
            print(f"[plan] {t1}/{f1.name}  +  {t2}/{f2.name}")
            used.update((f1, f2))
            manifest.append({"file1": str(f1), "file2": str(f2), "outputs": []})
            continue

        with tempfile.TemporaryDirectory(prefix="mitra_batch_") as tmp:
            cmd = [a.mitra, "--no-progress", "-o", tmp]
            if a.verify:
                cmd.append("--verify")
            if a.chunked:
                cmd.append("--chunked")
            if a.force_blob:
                cmd.append("-f")
            cmd += a.extra + [str(f1), str(f2)]
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=a.timeout)
                ok, err = r.returncode == 0, (r.stdout + r.stderr).strip().splitlines()
            except subprocess.TimeoutExpired:
                ok, err = False, ["timeout"]
            outs = sorted(Path(tmp).iterdir()) if ok else []
            if not ok or not outs:
                if ok:
                    msg = "no compatible layout for this pair"
                else:
                    msg = next((l for l in reversed(err) if "ERROR" in l), err[-1] if err else "failed")
                    if r.returncode == 3:
                        msg = "VERIFICATION FAILED: " + msg
                failures.append({"file1": str(f1), "file2": str(f2), "error": msg})
                if a.show_skips or "VERIFICATION" in msg:
                    print(f"[skip] {t1}/{f1.name} + {t2}/{f2.name}: {msg}")
                continue
            moved = []
            for o in outs:
                dest = a.out / o.name
                n = 1
                while dest.exists():
                    dest = a.out / f"{o.stem}.{n}{o.suffix}"
                    n += 1
                shutil.move(str(o), dest)
                moved.append(dest.name)
        used.update((f1, f2))
        manifest.append({"file1": str(f1), "file2": str(f2), "outputs": moved})
        print(f"[ok]   {t1}/{f1.name} + {t2}/{f2.name} -> {len(moved)} polyglot(s)")

    total = sum(len(v) for v in types.values())
    unused = [str(f) for fs in types.values() for f in fs if f not in used]
    if not a.dry_run:
        (a.out / "manifest.json").write_text(json.dumps(
            {"pairs": manifest, "failures": failures, "unused": unused}, indent=2))
    print(f"\npairs: {len(manifest)}  files used: {len(used)}/{total}  "
          f"unused: {len(unused)}  failed attempts: {len(failures)}")
    if not a.allow_reuse:
        flat = [x for m in manifest for x in (m["file1"], m["file2"])]
        assert len(flat) == len(set(flat)), "internal error: file reused"
    return 0


if __name__ == "__main__":
    sys.exit(main())
