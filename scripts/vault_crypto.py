#!/usr/bin/env python3
"""
AES-256-GCM + zlib authenticated vault helper.
Format of data/vault.enc: base64( b"AGV1" + 12-byte-random-nonce + AESGCM(key, nonce, zlib(json), b"AGV1") )

Local CLI usage (for local harvester automation):
  python scripts/vault_crypto.py unpack   # decrypts data/vault.enc -> data/{verified_pool,roman_fallback_pool,seen_ledger}.json (gitignored)
  python scripts/vault_crypto.py pack     # encrypts data/*.json -> data/vault.enc with a fresh 96-bit CSPRNG nonce
"""

import base64
import json
import os
import pathlib
import sys
import zlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"AGV1"
ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
VAULT_PATH = DATA_DIR / "vault.enc"
LOCAL_KEY_PATH = ROOT / ".vault_key"


def load_key_bytes() -> bytes:
    hex_key = os.environ.get("VAULT_KEY", "").strip()
    if not hex_key and LOCAL_KEY_PATH.exists():
        hex_key = LOCAL_KEY_PATH.read_text(encoding="utf-8").strip()
    if not hex_key:
        raise RuntimeError("Missing VAULT_KEY env var and .vault_key file.")
    key = bytes.fromhex(hex_key)
    if len(key) != 32:
        raise ValueError(f"Expected 32-byte (256-bit) key, got {len(key)} bytes.")
    return key


def encrypt_vault_dict(vault_obj: dict, key: bytes) -> bytes:
    raw_json = json.dumps(vault_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    compressed = zlib.compress(raw_json, level=9)
    nonce = os.urandom(12)  # Fresh 96-bit CSPRNG nonce on every seal
    ct = AESGCM(key).encrypt(nonce, compressed, MAGIC)
    blob = MAGIC + nonce + ct
    return base64.b64encode(blob) + b"\n"


def decrypt_vault_bytes(encoded_blob: bytes, key: bytes) -> dict:
    blob = base64.b64decode(encoded_blob.strip())
    if len(blob) < 16 or blob[:4] != MAGIC:
        raise ValueError("Invalid vault magic header.")
    nonce = blob[4:16]
    ct = blob[16:]
    compressed = AESGCM(key).decrypt(nonce, ct, MAGIC)
    raw_json = zlib.decompress(compressed)
    return json.loads(raw_json.decode("utf-8"))


def load_vault_in_memory() -> tuple[dict, bytes]:
    key = load_key_bytes()
    vault_obj = decrypt_vault_bytes(VAULT_PATH.read_bytes(), key)
    return vault_obj, key


def save_vault_from_memory(vault_obj: dict, key: bytes) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    VAULT_PATH.write_bytes(encrypt_vault_dict(vault_obj, key))


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in ("pack", "unpack", "verify"):
        print("Usage: vault_crypto.py [pack|unpack|verify]", file=sys.stderr)
        return 1

    cmd = sys.argv[1]
    if cmd == "verify":
        vault, _ = load_vault_in_memory()
        vp = len(vault.get("verified_pool", []))
        fp = len(vault.get("roman_fallback_pool", []))
        rec = len(vault.get("seen_ledger", {}).get("already_recommended", []))
        print(f"Vault integrity OK: verified_pool={vp}, fallback_pool={fp}, recommended={rec}")
        return 0

    if cmd == "unpack":
        vault, _ = load_vault_in_memory()
        for k, fname in [
            ("verified_pool", "verified_pool.json"),
            ("roman_fallback_pool", "roman_fallback_pool.json"),
            ("seen_ledger", "seen_ledger.json"),
        ]:
            (DATA_DIR / fname).write_text(
                json.dumps(vault[k], indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        print("Unpacked vault to gitignored data/*.json files.")
        return 0

    if cmd == "pack":
        key = load_key_bytes()
        vault = {
            "verified_pool": json.loads((DATA_DIR / "verified_pool.json").read_text(encoding="utf-8")),
            "roman_fallback_pool": json.loads((DATA_DIR / "roman_fallback_pool.json").read_text(encoding="utf-8")),
            "seen_ledger": json.loads((DATA_DIR / "seen_ledger.json").read_text(encoding="utf-8")),
        }
        save_vault_from_memory(vault, key)
        print(f"Packed data/*.json into {VAULT_PATH.name} ({VAULT_PATH.stat().st_size} bytes).")
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
