#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fuzz_opcodes.py — generate opcode-list stress variants of the polyglot DNG.

Modes (cycled over the generated files):
  count_big    : huge opcode count, tiny params            (count-loop stress)
  size_big     : one opcode with a multi-megabyte param    (size/alloc stress)
  size_trunc   : opcode claims a size larger than the tag  (bounds-check probe)
  id_sweep     : all known opcode ids 1..14 in one list     (dispatch stress)
  mixed        : bulk TrimBounds + random unknown opcodes

Optionally runs a target program on every generated file and reports
non-zero exits / crashes:

  python3 fuzz_opcodes.py --outdir fuzz --n 10 --run "./build/dng_parser_asan vuln {file}"

(Use only against decoders you own / are allowed to test.)
"""

import argparse
import os
import random
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_polyglot as bp  # noqa: E402


def big_count(n=200000, size=16):
    ops = [bp.op_trim_bounds(0, 0, 8, 8) for _ in range(n)]
    return bp.build_opcode_list(ops)


def big_size(size=4 << 20):
    ops = [bp.op_trim_bounds(0, 0, 8, 8), bp.op_unknown(0x7F01, b"A" * size)]
    return bp.build_opcode_list(ops)


def size_trunc(size=0x100000):
    # build opcode whose uint32 byteCount is huge but params are truncated
    hdr = struct.pack(">IIII", 0x7F02, 0x01030000, 1, size)
    return struct.pack(">I", 2) + bp.op_trim_bounds(0, 0, 8, 8) + hdr + b"B" * 64


def id_sweep():
    ops = []
    for i in range(1, 15):
        ops.append(bp._emit(i, b"\x00" * 16, 0x01030000, 0))
    return bp.build_opcode_list(ops)


def mixed(rng, n=4096):
    blob, _ = bp.make_opcode_set(16, 16, n, rng, None)
    return blob


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--outdir", default="fuzz")
    ap.add_argument("--n", type=int, default=10)
    ap.add_argument("--opcodes", type=int, default=1024)
    ap.add_argument("--run", default="", help="command template with {file}")
    ap.add_argument("--timeout", type=int, default=20)
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    rng = random.Random(1337)
    modes = [big_count, big_size, size_trunc, id_sweep, mixed]
    rows = []
    for i in range(args.n):
        mode = modes[i % len(modes)]
        name = mode.__name__
        blob = mode() if mode is not mixed else mixed(rng)
        dng = bp.build_dng(16, 16, [blob, blob, blob])
        path = os.path.join(args.outdir, "fuzz_%02d_%s.jpg" % (i, name))
        with open(path, "wb") as f:
            f.write(dng)
        status = "written (%d bytes)" % len(dng)
        if args.run:
            cmd = args.run.format(file=path)
            try:
                r = subprocess.run(cmd, shell=True, timeout=args.timeout,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                tail = (r.stderr or r.stdout)[-120:].decode("latin1", "replace").replace("\n", " ")
                status = "rc=%d %s" % (r.returncode, tail)
            except subprocess.TimeoutExpired:
                status = "TIMEOUT"
        rows.append((name, path, status))
        print("%-12s %-48s %s" % (name, path, status))
    return 0


if __name__ == "__main__":
    sys.exit(main())
