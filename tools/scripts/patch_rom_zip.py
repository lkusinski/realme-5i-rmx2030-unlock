#!/usr/bin/env python3
"""Replace boot.img inside a crDroid OTA zip without rebuilding everything.

Raw zip records of all other entries are copied byte-for-byte so offsets of
the metadata / metadata.pb property files at the start of the archive stay
identical (ota-property-files offsets remain valid). Only the local record,
central directory entry and EOCD offsets are updated as needed.

Usage: patch_rom_zip.py <rom.zip> <patched_boot.img> <out.zip>
"""
import struct
import sys
import zlib

LOCAL_SIG = 0x04034B50
CD_SIG = 0x02014B50
EOCD_SIG = 0x06054B50
BOOT_NAME = b"boot.img"


def read_exact(f, n):
    b = f.read(n)
    if len(b) != n:
        raise EOFError(f"short read {len(b)}/{n}")
    return b


def main():
    if len(sys.argv) != 4:
        print(__doc__)
        return 2
    zin, boot_path, zout = sys.argv[1:4]
    with open(boot_path, "rb") as f:
        boot = f.read()
    if len(boot) != 64 * 1024 * 1024:
        print("warning: boot.img is not 64 MiB:", len(boot), file=sys.stderr)

    c = zlib.compressobj(6, zlib.DEFLATED, -15)
    comp = c.compress(boot) + c.flush()
    crc = zlib.crc32(boot) & 0xFFFFFFFF
    print(f"boot.img {len(boot)} -> deflated {len(comp)} crc={crc:08x}")

    fin = open(zin, "rb")
    size = fin.seek(0, 2)
    tail = min(size, 65557)
    fin.seek(size - tail)
    t = fin.read(tail)
    pos = t.rfind(struct.pack("<I", EOCD_SIG))
    if pos < 0:
        raise SystemExit("EOCD not found")
    eocd = t[pos:pos + 22]
    (sig, disk, cd_disk, n_disk, n_total, cd_size, cd_off,
     com_len) = struct.unpack("<IHHHHIIH", eocd)
    comment = t[pos + 22:pos + 22 + com_len]
    print(f"entries={n_total} cd_off={cd_off} cd_size={cd_size} comment={com_len}")

    fin.seek(cd_off)
    cd_raw = fin.read(cd_size)
    entries = []
    p = 0
    for _ in range(n_total):
        hdr = cd_raw[p:p + 46]
        if len(hdr) != 46:
            raise EOFError("short central dir")
        vals = struct.unpack("<IHHHHHHIIIHHHHHII", hdr)
        (csig, ver_made, ver_need, flags, method, mtime, mdate, ecrc,
         csize, usize, nl, el, cl, dstart, iattr, eattr, off) = vals
        if csig != CD_SIG:
            raise SystemExit("bad central sig")
        name = cd_raw[p + 46:p + 46 + nl]
        extra = cd_raw[p + 46 + nl:p + 46 + nl + el]
        cent = cd_raw[p + 46 + nl + el:p + 46 + nl + el + cl]
        p += 46 + nl + el + cl
        entries.append(dict(ver_made=ver_made, ver_need=ver_need, flags=flags,
                            method=method, mtime=mtime, mdate=mdate, crc=ecrc,
                            csize=csize, usize=usize, name=name, extra=extra,
                            cent=cent, dstart=dstart, iattr=iattr, eattr=eattr,
                            off=off))
    entries.sort(key=lambda e: e["off"])
    if sum(1 for e in entries if e["name"] == BOOT_NAME) != 1:
        raise SystemExit("boot.img entry not found exactly once")
    for i, e in enumerate(entries):
        e["orig_end"] = entries[i + 1]["off"] if i + 1 < len(entries) else cd_off

    fout = open(zout, "wb")
    new_off = 0
    try:
        for i, e in enumerate(entries):
            fin.seek(e["off"])
            lh = read_exact(fin, 30)
            (lsig, lver, lflags, lmethod, lmtime, lmdate, lcrc, lcsize,
             lusize, lnl, lel) = struct.unpack("<IHHHHHIIIHH", lh)
            if lsig != LOCAL_SIG:
                raise SystemExit(f"bad local sig for {e['name']!r}")
            lname = read_exact(fin, lnl)
            lextra = read_exact(fin, lel)
            if lname != e["name"]:
                raise SystemExit("local/central name mismatch")
            raw_len = e["orig_end"] - e["off"]
            if raw_len < 30 + lnl + lel:
                raise SystemExit(f"bad record length for {e['name']!r}")
            e["new_off"] = new_off
            if e["name"] == BOOT_NAME:
                flags = e["flags"] & ~0x08 | 0x800
                lh2 = struct.pack("<IHHHHHIIIHH", LOCAL_SIG, 20, flags, 8,
                                  lmtime, lmdate, crc, len(comp), len(boot),
                                  len(lname), len(lextra))
                blob = lh2 + lname + lextra + comp
                fout.write(blob)
                e.update(flags=flags, method=8, crc=crc, csize=len(comp),
                         usize=len(boot))
                new_off += len(blob)
            else:
                fin.seek(e["off"])
                left = raw_len
                while left:
                    chunk = fin.read(min(left, 8 * 1024 * 1024))
                    if not chunk:
                        raise EOFError("short copy")
                    fout.write(chunk)
                    left -= len(chunk)
                new_off += raw_len
        cd_start = fout.tell()
        for e in entries:
            hdr = struct.pack("<IHHHHHHIIIHHHHHII", CD_SIG, e["ver_made"],
                              e["ver_need"], e["flags"], e["method"], e["mtime"],
                              e["mdate"], e["crc"], e["csize"], e["usize"],
                              len(e["name"]), len(e["extra"]), len(e["cent"]),
                              e["dstart"], e["iattr"], e["eattr"], e["new_off"])
            fout.write(hdr)
            fout.write(e["name"])
            fout.write(e["extra"])
            fout.write(e["cent"])
        cd_end = fout.tell()
        fout.write(struct.pack("<IHHHHIIH", EOCD_SIG, 0, 0, len(entries),
                               len(entries), cd_end - cd_start, cd_start,
                               len(comment)))
        fout.write(comment)
    finally:
        fout.close()
        fin.close()
    print("wrote", zout, "size", __import__("os").path.getsize(zout))


if __name__ == "__main__":
    raise SystemExit(main())
