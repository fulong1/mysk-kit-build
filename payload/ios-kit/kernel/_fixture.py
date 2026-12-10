# -*- coding: utf-8 -*-
"""生成一个带符号的 Mach-O fixture，用于验证 kcache.py 的解析/换算逻辑"""
import struct, sys

PAGE = 0x4000
TEXT_VM = 0xFFFFFFF007004000
DATA_VM = TEXT_VM + 0x100000

# 布局：header(32) + 3 条 cmd + __TEXT 数据 + __DATA 数据 + symtab + strtab
ncmds = 3
seg_cmd = 72
sym_cmd = 24
sizeofcmds = seg_cmd * 2 + sym_cmd
hdr = 32
text_off = hdr + sizeofcmds
text_size = 0x1000
data_off = text_off + text_size
data_size = 0x1000
sym_off = data_off + data_size
STRTAB = b"\x00_allproc\x00_kernproc\x00_main\x00"
strtab_off = sym_off + 16 * 3

def seg(name, vmaddr, vmsize, fileoff, filesize):
    return (struct.pack("<II", 0x19, seg_cmd)
            + name.ljust(16, b"\x00")
            + struct.pack("<QQQQ", vmaddr, vmsize, fileoff, filesize)
            + struct.pack("<iiII", 7, 7, 0, 0))

h = (struct.pack("<I", 0xFEEDFACF) + struct.pack("<iiIIIII", 0x0100000C, 2, 2, ncmds, sizeofcmds, 0, 0))

cmds = seg(b"__TEXT", TEXT_VM, text_size, text_off, text_size)
cmds += seg(b"__DATA", DATA_VM, data_size, data_off, data_size)
cmds += struct.pack("<IIII", 0x2, sym_cmd, sym_off, 3) + struct.pack("<II", strtab_off, len(STRTAB))

text = b"\x00" * text_size
data = bytearray(b"\x00" * data_size)
# allproc 放在 __DATA 偏移 0x100，kernproc 在 0x200
data[0x100:0x108] = struct.pack("<Q", DATA_VM + 0x100)
data[0x200:0x208] = struct.pack("<Q", DATA_VM + 0x200)

def nlist(strx, typ, sect, desc, val):
    return struct.pack("<IBBhQ", strx, typ, sect, desc, val)

syms = (nlist(1, 0x0F, 2, 0, DATA_VM + 0x100)      # _allproc
        + nlist(10, 0x0F, 2, 0, DATA_VM + 0x200)   # _kernproc
        + nlist(20, 0x0F, 1, 0, TEXT_VM + 0x10))   # _main

blob = h + cmds + text + bytes(data) + syms + STRTAB
open("kernelcache_fixture", "wb").write(blob)
print("fixture 写出:", len(blob), "B")
print("  __DATA vm=%#x off=%#x  allproc 期望 fileoff=%#x" % (DATA_VM, data_off, data_off + 0x100))
