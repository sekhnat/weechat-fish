"""Generate golden test vectors from the v0.13 fish.py + blowfish.so.

Usage: python3 -I make_vectors.py <dir with old fish.py and compiled blowfish.so> <out.json>

The old implementation (ctypes ECB + PyCryptodome CBC) is the compatibility
reference: the pure-Python implementation must reproduce these outputs
byte for byte.
"""

import importlib.util
import json
import random
import sys


def load_old_fish(directory):
    spec = importlib.util.spec_from_file_location("fish_old", directory + "/fish.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


KEYS = [
    "k",
    "8bytekey",
    "A" * 43,
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRST",  # 56
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTU",  # 57
    "z" * 72,
    "longkey-" * 10,  # 80
    "ключ-ünïcode-✓",
]

MESSAGES = [
    "hello",
    "a" * 7,
    "a" * 8,
    "a" * 9,
    "The quick brown fox jumps over the lazy dog " * 3,
    "héllo wörld ✓ 日本語",
    "x" * 300,
]


def main():
    old = load_old_fish(sys.argv[1])
    rng = random.Random(1080)
    out = {"ecb": [], "cbc": [], "ecb_truncated": [], "cbc_truncated": [],
           "dh1080_b64": [], "dh1080": [], "cbc_old_errors": []}

    for key in KEYS:
        for msg in MESSAGES:
            ct = old.blowcrypt_pack(msg, old.Blowfish(key))
            pt, broken, wrong = old.blowcrypt_unpack(ct, old.Blowfish(key))
            out["ecb"].append({"key": key, "plain": msg, "cipher": ct,
                               "decrypted": pt, "broken": broken})

    for key in KEYS:
        for msg in MESSAGES:
            iv = rng.randbytes(8)
            old.urandom = lambda n, iv=iv: iv
            k = "cbc:" + key
            try:
                ct = old.blowcrypt_pack(msg, old.Blowfish(k))
            except ValueError as e:
                # PyCryptodome refuses keys < 4 or > 56 bytes: the old
                # script could not use such CBC keys at all.
                out["cbc_old_errors"].append({"key": k, "error": str(e)})
                continue
            pt, broken, wrong = old.blowcrypt_unpack(ct, old.Blowfish(k))
            out["cbc"].append({"key": k, "plain": msg, "iv": iv.hex(),
                               "cipher": ct, "decrypted": pt, "broken": broken})

    # cut-off lines, as produced by servers truncating long messages
    for entry in out["ecb"]:
        if len(entry["cipher"]) > 40:
            for cut in (5, 13):
                ct = entry["cipher"][:-cut]
                pt, broken, _ = old.blowcrypt_unpack(ct, old.Blowfish(entry["key"]))
                out["ecb_truncated"].append({"key": entry["key"], "cipher": ct,
                                             "decrypted": pt, "broken": broken})
    for entry in out["cbc"]:
        if len(entry["cipher"]) > 40:
            for cut in (3, 9):
                ct = entry["cipher"][:-cut]
                try:
                    pt, broken, _ = old.blowcrypt_unpack(ct, old.Blowfish(entry["key"]))
                except old.MalformedError:
                    # old code fails when the base64 tail length is 1 mod 4
                    out["cbc_truncated"].append({"key": entry["key"], "cipher": ct,
                                                 "old_error": "MalformedError"})
                    continue
                out["cbc_truncated"].append({"key": entry["key"], "cipher": ct,
                                             "decrypted": pt, "broken": broken})

    for n in (2, 3, 32, 128, 135, 136):  # old encoder crashes on 1 byte
        raw = rng.randbytes(n)
        enc = old.dh1080_b64encode(raw)
        out["dh1080_b64"].append({"raw": raw.hex(), "encoded": enc,
                                  "decoded": old.dh1080_b64decode(enc).hex()})

    for cbc in (False, True):
        a_priv = int.from_bytes(rng.randbytes(135), "big")
        b_priv = int.from_bytes(rng.randbytes(135), "big")
        a = old.DH1080Ctx(cbc=cbc)
        a.private, a.public = a_priv, pow(old.g_dh1080, a_priv, old.p_dh1080)
        b = old.DH1080Ctx()
        b.private, b.public = b_priv, pow(old.g_dh1080, b_priv, old.p_dh1080)
        init = old.dh1080_pack(a)
        old.dh1080_unpack(init, b)
        finish = old.dh1080_pack(b)
        old.dh1080_unpack(finish, a)
        out["dh1080"].append({"cbc": cbc, "a_private": hex(a_priv),
                              "b_private": hex(b_priv), "init": init,
                              "finish": finish,
                              "a_secret": old.dh1080_secret(a),
                              "b_secret": old.dh1080_secret(b)})

    with open(sys.argv[2], "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print({k: len(v) for k, v in out.items()})


if __name__ == "__main__":
    main()
