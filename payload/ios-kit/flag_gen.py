#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ios-kit / flag_gen.py —— 生成或解析 flag 文件（与对端同格式）

格式: <96 字节 key>----<版本>----<上报 URL>

用法:
  python flag_gen.py --url https://c2.example.com/api/upload --out ../Resources/flag
  python flag_gen.py --read ../Resources/flag
  python flag_gen.py --read-signed 某个.app/flag
"""
import argparse, hashlib, os, secrets, sys


def gen(url, ver="6", key=None):
    key = key or secrets.token_hex(48)          # 96 个 hex 字符 = 96 字节
    return {"key": key, "ver": str(ver), "url": url,
            "text": "%s----%s----%s" % (key, ver, url)}


def parse(text):
    parts = text.strip().split("----")
    if len(parts) < 3:
        return None
    return {"key": parts[0], "ver": parts[1], "url": parts[2]}


def seal_key(key):
    return hashlib.sha256(key.encode()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8080/api/upload")
    ap.add_argument("--ver", default="6")
    ap.add_argument("--key", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--read", default="")
    a = ap.parse_args()

    if a.read:
        p = parse(open(a.read, encoding="utf-8").read())
        if not p:
            print("格式不对"); return 1
        print("key  : %s…(%d)" % (p["key"][:16], len(p["key"])))
        print("ver  :", p["ver"])
        print("url  :", p["url"])
        print("AES key(sha256):", seal_key(p["key"]))
        return 0

    f = gen(a.url, a.ver, a.key or None)
    print("flag :", f["text"])
    print("AES key(sha256):", seal_key(f["key"]))
    if a.out:
        os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
        open(a.out, "w", encoding="utf-8").write(f["text"])
        print("written:", os.path.abspath(a.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
