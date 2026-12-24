#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DNG polyglot inspector.

Reads a (possibly disguised) file and reports, from both views at once:
  * TIFF/DNG side: header, IFD0 tags, OpcodeList1/2/3 opcode counts,
    opcode id histogram, max param size, unknown-opcode count
  * ZIP side: EOCD, central directory entries, local header offsets
    (must point inside the file), CRC check

Usage:
    python3 dng_inspect.py IMG-20241224-WA0000.jpg
    python3 dng_inspect.py --json out.jpg
"""

import json
import struct
import sys
import zipfile

TAG_NAMES = {
    254: "NewSubfileType", 256: "ImageWidth", 257: "ImageLength",
    258: "BitsPerSample", 259: "Compression", 262: "PhotometricInterpretation",
    271: "Make", 272: "Model", 273: "StripOffsets", 274: "Orientation",
    277: "SamplesPerPixel", 278: "RowsPerStrip", 279: "StripByteCounts",
    284: "PlanarConfiguration", 33421: "CFARepeatPatternDim",
    33422: "CFAPattern", 50706: "DNGVersion", 50707: "DNGBackwardVersion",
    50708: "UniqueCameraModel", 50717: "WhiteLevel", 50721: "ColorMatrix1",
    51009: "OpcodeList1", 51010: "OpcodeList2", 51011: "OpcodeList3",
}
TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8}


def parse_tiff(data):
    if data[:2] == b"II":
        e = "<"
    elif data[:2] == b"MM":
        e = ">"
    else:
        raise ValueError("not a TIFF header")
    magic, ifd_off = struct.unpack_from(e + "HI", data, 2)
    if magic != 42:
        raise ValueError("bad TIFF magic %d" % magic)
    n = struct.unpack_from(e + "H", data, ifd_off)[0]
    tags = {}
    p = ifd_off + 2
    for _ in range(n):
        tag, typ, count = struct.unpack_from(e + "HHI", data, p)
        size = TYPE_SIZE.get(typ, 1) * count
        if size <= 4:
            raw = data[p + 8:p + 8 + size]
        else:
            off = struct.unpack_from(e + "I", data, p + 8)[0]
            raw = data[off:off + size]
        tags[tag] = raw
        p += 12
    return e, tags


def talk(raw, e):
    if e == ">":
        return struct.unpack(">I", raw)[0]
    return struct.unpack("<I", raw)[0]


def walk_opcodes(blob):
    """blob: big-endian opcode list as stored in the tag."""
    if len(blob) < 4:
        return {"error": "too short"}
    count = struct.unpack_from(">I", blob, 0)[0]
    p = 4
    ids = {}
    max_size = 0
    unknown = 0
    known = {1: "WarpRectilinear", 2: "WarpFisheye", 3: "FixVignetteRadial",
             4: "FixBadPixelsConstant", 5: "FixBadPixelsList", 6: "TrimBounds",
             7: "MapTable", 8: "MapPolynomial", 9: "GainMap",
             10: "DeltaPerRow", 11: "DeltaPerColumn", 12: "ScalePerRow",
             13: "ScalePerColumn", 14: "WarpRectilinear2"}
    bad = []
    for i in range(count):
        if p + 16 > len(blob):
            bad.append("truncated header at opcode %d" % i)
            break
        op_id, ver, flags, size = struct.unpack_from(">IIII", blob, p)
        p += 16
        if p + size > len(blob):
            bad.append("opcode %d size %d overruns list" % (i, size))
            break
        p += size
        ids[op_id] = ids.get(op_id, 0) + 1
        max_size = max(max_size, size)
        if op_id not in known:
            unknown += 1
    return {
        "count": count,
        "parsed": sum(ids.values()),
        "consumed": p,
        "total": len(blob),
        "exact_fit": p == len(blob),
        "max_param_size": max_size,
        "unknown_opcodes": unknown,
        "id_histogram": {("0x%X" % k if k > 63 else "%d(%s)" % (k, known[k])):
                         v for k, v in sorted(ids.items())},
        "errors": bad,
    }


def inspect_zip(path):
    out = {}
    with open(path, "rb") as f:
        data = f.read()
    eocd = data.rfind(b"PK\x05\x06")
    out["has_eocd"] = eocd >= 0
    if eocd < 0:
        return out
    cd_size, cd_off = struct.unpack_from("<II", data, eocd + 12)
    out["eocd_offset"] = eocd
    out["cd_offset"] = cd_off
    out["cd_inside_file"] = cd_off + cd_size <= len(data)
    out["prefix_bytes"] = cd_off  # where the archive starts (DNG length)
    try:
        with zipfile.ZipFile(path) as z:
            out["testzip"] = z.testzip()
            out["entries"] = [
                {"name": i.filename, "size": i.file_size,
                 "compressed": i.compress_size,
                 "header_offset": i.header_offset,
                 "crc": "0x%08X" % i.CRC}
                for i in z.infolist()
            ]
    except Exception as ex:  # noqa
        out["zip_error"] = repr(ex)
    return out


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    as_json = "--json" in sys.argv
    if not args:
        print(__doc__)
        return 1
    path = args[0]
    with open(path, "rb") as f:
        data = f.read()

    rep = {"file": path, "size": len(data)}
    try:
        e, tags = parse_tiff(data)
        rep["tiff"] = {
            "endian": "little" if e == "<" else "big",
            "tags": {TAG_NAMES.get(k, str(k)): len(v) for k, v in tags.items()},
            "width": struct.unpack(e + "I", tags[256])[0],
            "height": struct.unpack(e + "I", tags[257])[0],
            "opcode_lists": {},
        }
        for t in (51009, 51010, 51011):
            if t in tags:
                rep["tiff"]["opcode_lists"][TAG_NAMES[t]] = walk_opcodes(tags[t])
    except Exception as ex:  # noqa
        rep["tiff_error"] = repr(ex)

    rep["zip"] = inspect_zip(path)
    if as_json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0

    print("file: %s (%d bytes)" % (path, len(data)))
    t = rep.get("tiff")
    if t:
        print("[TIFF/DNG] %s endian, %dx%d, %d tags"
              % (t["endian"], t["width"], t["height"], len(t["tags"])))
        for n, o in t["opcode_lists"].items():
            print("  %s: %d opcodes, parsed=%d, unknown=%d, max_param=%d, "
                  "exact_fit=%s" % (n, o["count"], o["parsed"], o["unknown_opcodes"],
                                    o["max_param_size"], o["exact_fit"]))
            if o["errors"]:
                print("    errors:", o["errors"])
    else:
        print("[TIFF/DNG] parse error:", rep.get("tiff_error"))

    z = rep["zip"]
    if z.get("has_eocd"):
        print("[ZIP] prefix=%d bytes, cd_inside_file=%s, testzip=%r"
              % (z["prefix_bytes"], z["cd_inside_file"], z.get("testzip")))
        for en in z.get("entries", []):
            print("  %-40s %8d bytes  off=%d" % (en["name"], en["size"],
                                                en["header_offset"]))
    else:
        print("[ZIP] no EOCD")
    return 0


if __name__ == "__main__":
    sys.exit(main())
