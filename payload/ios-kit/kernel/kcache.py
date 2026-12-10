#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ios-kit / kernel/kcache.py —— 自研 kernelcache 解析器 + 偏移导出

作用：替代对端的 libxpf / libgrabkernel2（那两个是人家的二进制）。
我们自己做：
  1. 解析 kernelcache（Mach-O，arm64 / arm64e，thin 或 fat）
  2. 从 LC_SYMTAB 取符号 → vmaddr → 换算成文件偏移
  3. 符号被 strip 时，用字符串 xref 兜底定位（allproc / kernproc 等）
  4. 导出 Swift 常量文件，运行时直接吃

用法:
  python kcache.py --file kernelcache --symbols allproc,kernproc,initproc --json out.json
  python kcache.py --file kernelcache --swift Offsets.swift --build 22H390
  python kcache.py --file libchoma.dylib --list-segments        # 自测用
"""
import argparse, json, os, struct, sys

LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2

# 我们要找的内核符号（提权链需要的）
WANTED = ["allproc", "kernproc", "initproc", "launchd", "_proc_find", "cs_enforcement_disabled"]


def parse_header(d, off=0):
    magic = struct.unpack("<I", d[off:off + 4])[0]
    if magic != 0xFEEDFACF:
        return None
    cputype, cpusub, ftype, ncmds, sizeofcmds, flags, _ = struct.unpack(
        "<iiIIIII", d[off + 4:off + 32])
    return {"off": off, "cputype": cputype, "cpusub": cpusub, "filetype": ftype,
            "ncmds": ncmds, "sizeofcmds": sizeofcmds, "flags": flags, "hdr": 32}


def iter_cmds(d, h):
    p = h["off"] + h["hdr"]
    for _ in range(h["ncmds"]):
        if p + 8 > len(d):
            break
        cmd, size = struct.unpack("<II", d[p:p + 8])
        if size < 8:
            break
        yield cmd, p, size
        p += size


def segments(d, h):
    out = []
    for cmd, p, size in iter_cmds(d, h):
        if cmd != LC_SEGMENT_64:
            continue
        name = d[p + 8:p + 24].split(b"\x00")[0].decode("latin1")
        vmaddr, vmsize, fileoff, filesize = struct.unpack("<QQQQ", d[p + 24:p + 56])
        maxprot, initprot, nsects, flags = struct.unpack("<iiII", d[p + 56:p + 72])
        out.append({"name": name, "vmaddr": vmaddr, "vmsize": vmsize,
                    "fileoff": fileoff, "filesize": filesize,
                    "initprot": initprot, "nsects": nsects})
    return out


def symbols(d, h, limit=200000):
    out = {}
    for cmd, p, size in iter_cmds(d, h):
        if cmd != LC_SYMTAB:
            continue
        symoff, nsyms, stroff, strsize = struct.unpack("<IIII", d[p + 8:p + 24])
        n = min(nsyms, limit)
        for i in range(n):
            q = symoff + i * 16
            if q + 16 > len(d):
                break
            n_strx, n_type, n_sect, n_desc, n_value = struct.unpack("<IBBhQ", d[q:q + 16])
            if n_type & 0xE0:
                continue
            s = stroff + n_strx
            e = d.find(b"\x00", s, min(s + 256, len(d)))
            if e < 0:
                continue
            name = d[s:e].decode("latin1")
            out[name] = n_value
    return out


def vaddr_to_off(segs, va):
    for s in segs:
        if s["vmaddr"] <= va < s["vmaddr"] + s["vmsize"] and s["filesize"]:
            return s["fileoff"] + (va - s["vmaddr"])
    return None


def xref_fallback(d, segs, needle):
    """符号被 strip 时的兜底：找字符串所在 file offset，再找引用它的指针/指令"""
    hits = []
    start = 0
    nb = needle.encode()
    while True:
        i = d.find(nb, start)
        if i < 0:
            break
        hits.append(i)
        start = i + 1
        if len(hits) > 8:
            break
    out = []
    for off in hits:
        # 找引用该地址的 8 字节指针（数据段 xref）
        for s in segs:
            if not (s["fileoff"] <= off < s["fileoff"] + s["filesize"]):
                continue
            va = s["vmaddr"] + (off - s["fileoff"])
            pat = struct.pack("<Q", va)
            j = d.find(pat)
            if j >= 0:
                out.append({"string_off": off, "string_va": va, "ptr_off": j})
    return out


def analyze(path, wants=None, limit=200000):
    d = open(path, "rb").read()
    # fat 头：取第一个 arm64 切片
    if struct.unpack(">I", d[:4])[0] in (0xCAFEBABE, 0xCAFEBABF):
        n = struct.unpack(">I", d[4:8])[0]
        for i in range(n):
            base = 8 + i * 20
            cpu, sub, off, size, align = struct.unpack(">iiIII", d[base:base + 20])
            h = parse_header(d, off)
            if h:
                break
        else:
            raise SystemExit("no arm64 slice")
    else:
        h = parse_header(d, 0)
        if not h:
            raise SystemExit("不是 Mach-O：%s" % path)

    segs = segments(d, h)
    syms = symbols(d, h, limit)
    wants = wants or WANTED
    found = {}
    for w in wants:
        cand = [k for k in syms if k.strip("_") == w.strip("_") or k.endswith(w)]
        if cand:
            va = syms[cand[0]]
            found[w] = {"symbol": cand[0], "vmaddr": hex(va),
                        "fileoff": hex(vaddr_to_off(segs, va)) if vaddr_to_off(segs, va) is not None else None}
        else:
            xr = xref_fallback(d, segs, w)
            found[w] = {"symbol": None, "xref": xr[:3] or None}
    return {"file": os.path.abspath(path), "size": len(d),
            "segments": segs, "symbol_count": len(syms),
            "found": found, "symtab_present": bool(syms)}


def emit_swift(rep, build, out):
    L = ["// generated by kcache.py -- build %s" % build,
         "// file offsets of kernel symbols (apply KASLR slide at runtime)",
         "import Foundation", "",
         "enum KernelOffsets {",
         '    static let build = "%s"' % build]
    for k, v in rep["found"].items():
        if v.get("fileoff"):
            L.append("    static let %s: UInt64 = %s" % (k.strip("_"), v["fileoff"]))
        else:
            L.append("    // %s: unresolved (needs xref / runtime)" % k)
    L += ["}", ""]
    open(out, "w", encoding="utf-8").write("\n".join(L))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", required=True)
    ap.add_argument("--symbols", default="")
    ap.add_argument("--json", default="")
    ap.add_argument("--swift", default="")
    ap.add_argument("--build", default="")
    ap.add_argument("--list-segments", action="store_true")
    a = ap.parse_args()

    wants = [x.strip() for x in a.symbols.split(",") if x.strip()] or None
    rep = analyze(a.file, wants)
    print("文件: %s  %.2f MB" % (rep["file"], rep["size"] / 1048576))
    print("符号数: %d" % rep["symbol_count"])
    print("段:")
    for s in rep["segments"][:12]:
        print("   %-16s vm=%#x off=%#x size=%#x" % (s["name"], s["vmaddr"], s["fileoff"], s["filesize"]))
    if a.list_segments:
        return 0
    print("目标符号:")
    for k, v in rep["found"].items():
        print("   %-24s %s" % (k, v))
    if a.json:
        open(a.json, "w", encoding="utf-8").write(json.dumps(rep, ensure_ascii=False, indent=2))
        print("JSON:", a.json)
    if a.swift:
        emit_swift(rep, a.build or "custom", a.swift)
        print("Swift:", a.swift)
    return 0


if __name__ == "__main__":
    sys.exit(main())
