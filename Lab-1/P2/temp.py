# recover_flag.py
import hashlib
import sys

def gen_key(seed: int, length: int) -> bytes:
    # seed is an int between 0 and 127
    key = bytes([seed])
    while len(key) < length:
        # sha over the bytes of key so far, take first digest byte, mod 128
        next_b = hashlib.sha256(key).digest()[0] % 128
        key += bytes([next_b])
    return key

def decrypt_with_seed(cipher: bytes, seed: int) -> bytes:
    key = gen_key(seed, len(cipher))
    # group_add did (key[i] + pt[i]) % 128 -> cipher
    # so pt = (cipher - key) % 128
    pt_bytes = bytes(((c - k) % 128) for c, k in zip(cipher, key))
    return pt_bytes

def looks_like_flag(pt: bytes) -> bool:
    # adjust this to other heuristics if needed
    try:
        s = pt.decode('ascii')
    except UnicodeDecodeError:
        return False
    # common check — you said it starts with cs409m{
    return s.startswith("cs409m{") or "flag" in s.lower()

def main():
    if len(sys.argv) != 2:
        print("Usage: python3 recover_flag.py ciphertext.enc")
        return
    fname = sys.argv[1]
    cipher = open(fname, "rb").read()
    found = []
    for seed in range(128):
        pt = decrypt_with_seed(cipher, seed)
        if looks_like_flag(pt):
            try:
                print(f"Seed {seed} -> {pt.decode('ascii')}")
            except:
                print(f"Seed {seed} -> bytes: {pt!r}")
            found.append((seed, pt))
    if not found:
        # if no ascii match, print best candidates (printable fraction)
        def printable_fraction(b):
            return sum(32 <= x < 127 for x in b) / len(b)
        real = [(seed, decrypt_with_seed(cipher, seed)) for seed in range(128)]
        cands = sorted(((seed, decrypt_with_seed(cipher, seed)) for seed in range(128)),
                       key=lambda t: -printable_fraction(t[1]))
        for i in range(128):
            print(real[i])
        print("No direct ascii match found. Top 5 candidates by printable fraction:")
        for seed, pt in cands[:5]:
            print(f"Seed {seed}: {printable_fraction(pt):.3f} -> {pt[:200]!r}")

if __name__ == "__main__":
    main()
