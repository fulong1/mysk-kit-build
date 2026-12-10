#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ios-kit / Selftest —— 用对端同协议把一条加密上报打到本地 C2，验证落库与卡片"""
import base64, hashlib, json, os, sys, threading, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
C2 = os.path.join(ROOT, "c2")
sys.path.insert(0, C2)
sys.path.insert(0, HERE)
os.chdir(C2)

import server as srv
from Crypto.Cipher import AES


def seal(plain, key):
    k = hashlib.sha256(key.encode()).digest()
    nonce = os.urandom(12)
    c = AES.new(k, AES.MODE_GCM, nonce=nonce)
    ct, tag = c.encrypt_and_digest(plain)
    return nonce + ct + tag          # CryptoKit combined 布局: nonce|ct|tag


def post(base, path, obj):
    req = urllib.request.Request(base + path, data=json.dumps(obj).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode())


def check(name, cond, extra=""):
    print("[%s] %-22s %s" % ("PASS" if cond else "FAIL", name, extra))
    return bool(cond)


def main():
    KEY = "a" * 96
    srv.CFG["public"] = "http://127.0.0.1:18102"
    srv.CFG["flag_key"] = KEY
    srv.init_db()
    httpd = srv.ThreadingHTTPServer(("127.0.0.1", 18102), srv.H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    time.sleep(0.3)
    B = "http://127.0.0.1:18102"
    DEV = "ios-kit-selftest"
    ok = 0

    # 1) 心跳（明文）
    r = post(B, "/api/upload", {"type": "heartbeat", "name": "hb", "device": DEV,
                                "model": "iPhone", "os": "18.7.12", "ver": "6", "enc": "none",
                                "data": base64.b64encode(json.dumps({"root": True}).encode()).decode()})
    ok += check("心跳明文入 event", r.get("ok") is True, str(r))

    # 2) 相册（AES-256-GCM，对端同协议）
    jpeg = b"\xff\xd8" + os.urandom(2048) + b"\xff\xd9"
    r = post(B, "/api/upload", {"type": "photo", "name": "IMG_0001.JPG", "device": DEV,
                                "enc": "aes-256-gcm",
                                "data": base64.b64encode(seal(jpeg, KEY)).decode()})
    ok += check("加密照片解密入库", r.get("ok") is True and r.get("bytes") == len(jpeg), str(r))

    # 3) Telegram 容器（模拟 tdata）
    blob = b"TDF$" + os.urandom(4096)
    r = post(B, "/api/upload", {"type": "telegram", "name": "postbox/tgnet.dat", "device": DEV,
                                "enc": "aes-256-gcm",
                                "data": base64.b64encode(seal(blob, KEY)).decode()})
    ok += check("telegram 容器入库", r.get("ok") is True, str(r))

    # 4) 钥匙串
    r = post(B, "/api/upload", {"type": "keychain", "name": "keychain-2.db", "device": DEV,
                                "enc": "aes-256-gcm",
                                "data": base64.b64encode(seal(os.urandom(8192), KEY)).decode()})
    ok += check("keychain 入库", r.get("ok") is True)

    # 5) 错误的 key 必须解不开
    bad = post(B, "/api/upload", {"type": "photo", "name": "bad.jpg", "device": DEV,
                                  "enc": "aes-256-gcm",
                                  "data": base64.b64encode(seal(jpeg, "wrong-key")).decode()})
    ok += check("错误密钥被拒", bad.get("ok") is False, str(bad)[:60])

    # 6) 落库与卡片
    con = srv.db()
    n_photo = con.execute("SELECT COUNT(*) FROM photos WHERE device=?", (DEV,)).fetchone()[0]
    n_sess = con.execute("SELECT COUNT(*) FROM sessions WHERE device=?", (DEV,)).fetchone()[0]
    n_ev = con.execute("SELECT COUNT(*) FROM events WHERE device=?", (DEV,)).fetchone()[0]
    con.close()
    ok += check("DB 计数", n_photo == 1 and n_sess == 2 and n_ev >= 1,
                "photo=%d session=%d event=%d" % (n_photo, n_sess, n_ev))

    import report as rep
    card = rep.render(srv.device_card(DEV))
    ok += check("卡片相册=1", "相册: 1 张" in card)
    ok += check("卡片 TG=已获取", "TG: 已获取" in card)
    print("\n---- 卡片 ----\n" + card)

    httpd.shutdown()
    print("\n%d/8" % ok)
    return 0 if ok == 8 else 1


if __name__ == "__main__":
    sys.exit(main())
