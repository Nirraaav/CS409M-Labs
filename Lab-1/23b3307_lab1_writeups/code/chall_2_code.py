import hashlib

def gen_key(seed: int, length: int) -> bytes:
    key = bytes([seed])
    while len(key) < length:
        key += bytes([hashlib.sha256(key).digest()[0] % 128])
    return key

def decrypt_with_seed(cipher: bytes, seed: int) -> bytes:
    key = gen_key(seed, len(cipher))
    pt_bytes = bytes(((c - k) % 128) for c, k in zip(cipher, key))
    return pt_bytes

cipher = open("ciphertext.enc", "rb").read()

real = [(seed, decrypt_with_seed(cipher, seed)) for seed in range(128)]
for i in range(128):
    print(real[i])
