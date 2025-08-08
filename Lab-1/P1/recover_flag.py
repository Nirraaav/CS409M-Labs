#!/usr/bin/env python3
from Crypto.Util.strxor import strxor
import string

def pretty(bs):
    try:
        return bs.decode('utf-8')
    except:
        return repr(bs)

# --- load ciphertexts ---
with open("ciphertext1.enc","rb") as f:
    c1 = f.read().strip()
with open("ciphertext2.enc","rb") as f:
    c2 = f.read().strip()

assert(len(c1) == len(c2))

xored = strxor(c1, c2)   # FLAG xor MESG

# flag_prefix = b"cs409m{one_time_pad_key_reuse_compromises_security"
flag_prefix = b"cs409m{"
k = len(flag_prefix)

print("FLAG prefix (known):", flag_prefix)
print("Computing MESG prefix = xored_prefix xor flag_prefix ...")
mesg_prefix = strxor(xored[:k], flag_prefix)
print("MESG prefix:", pretty(mesg_prefix))

# compute key prefix too (optional)
key_prefix = strxor(c1[:k], flag_prefix)
print("Key prefix (hex):", key_prefix.hex())

# msg_prefix1 = b"Cryptanalysis frequently involves statistical attack" 
msg_prefix1 = b"Cryptanalysis"
k1 = len(msg_prefix1)
ans = strxor(xored[:k1], msg_prefix1)
print("ans prefix:", pretty(ans))

for i in range(0, 26):
    char = chr(i + ord('a'))
    msg_prefix = msg_prefix1 + char.encode()
    k1 = len(msg_prefix)
    ans = strxor(xored[:k1], msg_prefix)
    print(f"Trying with '{char}': ans prefix = {pretty(ans)}")