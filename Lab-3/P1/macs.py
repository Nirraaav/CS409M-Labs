from cryptography.hazmat.primitives import hashes, cmac, hmac
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Read inputs
with open("message.txt", "rb") as f:
    msg = f.read()

with open("key.hex") as f:
    key = bytes.fromhex(f.read().strip())

with open("iv.hex") as f:
    iv = bytes.fromhex(f.read().strip())

# MAC1: HMAC-SHA256
h = hmac.HMAC(key, hashes.SHA256())
h.update(msg)
MAC1 = h.finalize().hex()

# MAC2: CMAC-AES128
c = cmac.CMAC(algorithms.AES(key))
c.update(msg)
MAC2 = c.finalize().hex()

# MAC3: GMAC-AES128
aesgcm = AESGCM(key)
# GMAC is just AES-GCM auth without plaintext encryption
aesgcm.encrypt(iv, b"", msg)  # treat msg as "associated data"
MAC3 = aesgcm.encrypt(iv, b"", msg)[-16:].hex()  # last 16 bytes = tag

print(f"cs409m{{{MAC1}_{MAC2}_{MAC3}}}")
