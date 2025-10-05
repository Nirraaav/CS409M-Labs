#!/usr/bin/env python3
"""
check_mac.py

Compute:
 - MAC1 = HMAC-SHA256(message, key)
 - MAC2 = CMAC-AES-128(message, key)
 - MAC3 = GMAC-AES-128(message as AAD, key, iv)  <-- GMAC treats the message as AAD and plaintext is empty

Reads (by default) from:
 - message.txt
 - key.hex
 - iv.hex

Outputs the final flag:
 cs409m{<mac1>_<mac2>_<mac3>}
"""
import sys
import binascii
import hmac
import hashlib
import argparse

try:
    from Crypto.Hash import CMAC
    from Crypto.Cipher import AES
except Exception:
    sys.stderr.write("PyCryptodome is required. Install with: pip install pycryptodome\n")
    sys.exit(2)


def read_and_clean_hex_file(path):
    raw = open(path, "r", encoding="utf-8").read()
    # remove common separators and 0x prefixes and whitespace
    cleaned = raw.replace("0x", "").replace("0X", "").replace(":", "")
    cleaned = "".join(cleaned.split())  # remove whitespace/newlines/tabs
    return cleaned


def safe_unhexlify(hexstr, name="value"):
    if hexstr == "":
        return b""
    if len(hexstr) % 2 == 1:
        raise ValueError(f"{name} hex length is odd ({len(hexstr)}).")
    try:
        return binascii.unhexlify(hexstr)
    except binascii.Error as e:
        raise ValueError(f"Invalid hex in {name}: {e}")


def compute_hmac_sha256(key_bytes, msg_bytes):
    return hmac.new(key_bytes, msg_bytes, hashlib.sha256).hexdigest()


def compute_cmac_aes(key_bytes, msg_bytes):
    # CMAC using AES block cipher (PyCryptodome)
    cobj = CMAC.new(key_bytes, ciphermod=AES)
    cobj.update(msg_bytes)
    return cobj.hexdigest()


def compute_gmac_aes(key_bytes, iv_bytes, msg_bytes_as_aad):
    # GMAC = GCM with empty plaintext and message used as AAD
    # Use AES.MODE_GCM with nonce=iv (PyCryptodome)
    # update() sets AAD; encrypt(b"") sets empty plaintext; digest() returns tag
    cipher = AES.new(key_bytes, AES.MODE_GCM, nonce=iv_bytes)
    if msg_bytes_as_aad:
        cipher.update(msg_bytes_as_aad)
    # no plaintext to encrypt; just finalize to get tag
    cipher.encrypt(b"")
    tag = cipher.digest()
    return binascii.hexlify(tag).decode()


def main():
    ap = argparse.ArgumentParser(description="Compute HMAC-SHA256, CMAC-AES128, GMAC-AES128 and print flag")
    ap.add_argument("--message", "-m", default="message.txt", help="message file (default: message.txt)")
    ap.add_argument("--key", "-k", default="key.hex", help="key file containing hex (default: key.hex)")
    ap.add_argument("--iv", "-i", default="iv.hex", help="iv file containing hex (default: iv.hex)")
    args = ap.parse_args()

    # read files
    try:
        msg_bytes = open(args.message, "rb").read()
    except FileNotFoundError:
        sys.stderr.write(f"ERROR: message file '{args.message}' not found.\n")
        sys.exit(3)

    try:
        key_hex = read_and_clean_hex_file(args.key)
    except FileNotFoundError:
        sys.stderr.write(f"ERROR: key file '{args.key}' not found.\n")
        sys.exit(4)

    try:
        iv_hex = read_and_clean_hex_file(args.iv)
    except FileNotFoundError:
        sys.stderr.write(f"ERROR: iv file '{args.iv}' not found.\n")
        sys.exit(5)

    # parse hex to bytes
    try:
        key_bytes = safe_unhexlify(key_hex, "key")
    except ValueError as e:
        sys.stderr.write(f"ERROR: {e}\n")
        sys.exit(6)

    try:
        iv_bytes = safe_unhexlify(iv_hex, "iv")
    except ValueError as e:
        sys.stderr.write(f"ERROR: {e}\n")
        sys.exit(7)

    # sanity checks / warnings
    if len(key_bytes) != 16:
        sys.stderr.write(f"WARNING: key is {len(key_bytes)} bytes long; AES-128 expects 16 bytes (32 hex chars).\n")
    if len(iv_bytes) != 12:
        sys.stderr.write(f"NOTE: iv is {len(iv_bytes)} bytes long; 12 bytes (96 bits) is the common GCM nonce size.\n")

    # compute MACs
    try:
        mac1 = compute_hmac_sha256(key_bytes, msg_bytes).lower()
    except Exception as e:
        sys.stderr.write(f"ERROR computing HMAC-SHA256: {e}\n")
        sys.exit(8)

    try:
        mac2 = compute_cmac_aes(key_bytes, msg_bytes).lower()
    except Exception as e:
        sys.stderr.write(f"ERROR computing CMAC-AES: {e}\n")
        sys.exit(9)

    try:
        # GMAC: treat message as AAD (authenticate-only), no plaintext
        mac3 = compute_gmac_aes(key_bytes, iv_bytes, msg_bytes).lower()
    except Exception as e:
        sys.stderr.write(f"ERROR computing GMAC-AES: {e}\n")
        sys.exit(10)

    # print("MAC1 (HMAC-SHA256) : " + mac1)
    # print("MAC2 (CMAC-AES128): " + mac2)
    # print("MAC3 (GMAC-AES128): " + mac3)
    # print()
    flag = f"cs409m{{{mac1}_{mac2}_{mac3}}}"
    # print("FLAG (case-insensitive):")
    print(flag)


if __name__ == "__main__":
    main()
