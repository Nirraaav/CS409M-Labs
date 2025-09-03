from pwn import *
from Crypto.Util.Padding import pad, unpad
from Crypto.Cipher import AES
from Crypto.Util.strxor import strxor

HOST = "0.cloud.chals.io"
PORT = 12423

# target = process(["python", "./server.py"])
target = remote(HOST, PORT)

def recvuntil(msg):
    resp = target.recvuntil(msg.encode()).decode()
    print(resp)
    return resp

def sendline(msg):
    print(msg)
    target.sendline(msg.encode())

def recvline():
    resp = target.recvline().decode().strip()
    print(resp)
    return resp

def recvall():
    resp = target.recvall().decode()
    print(resp)
    return resp


def choice1(params: str) -> str:
    recvuntil("parameters: ")
    sendline("1")
    recvuntil("parameters: ")
    sendline(params)
    recvuntil("hex): ")
    ciphertext_hex = recvline().strip()
    return ciphertext_hex

def choice2(params_enc: str) -> (bool, str):
    recvuntil("parameters: ")
    sendline("2")
    recvuntil("hex): ")
    sendline(params_enc)
    resp = recvline().strip()
    # The server prints different one-line messages; match those used by the template
    if resp == "Invalid parameters! Incorrect padding or Non-ASCII characters detected!":
        # next line is "Invalid Decryption Result (hex): <hex>"
        recvuntil("hex): ")
        leaked = recvline().strip()
        return False, leaked
    elif resp == "Your parameters have been successfully submitted!":
        return False, ""
    elif resp == "Welcome, admin!":
        recvuntil("flag: ")
        flag_hex = recvline().strip()
        return True, flag_hex
    else:
        # fallback: return raw response
        return False, resp

# ---- exploit starts here ----

def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

# 1) Get an encryption for a known plaintext P0 (choose a short param)
P = "X=Y"               # short, passes validate (exactly one '='), doesn't contain admin=true
ct_hex = choice1(P)
ct = bytes.fromhex(ct_hex)

# Extract first block C0 and remember P0_padded (what was actually the first 16 bytes after pad)
block_size = AES.block_size
P_padded = pad(P.encode(), block_size)
P0 = P_padded[:block_size]
C0 = ct[:block_size]

print(f"[+] Obtained C0: {C0.hex()}")
print(f"[+] Known first padded plaintext block (P0): {P0.hex()}")

# 2) Send C0 || C0 to the decrypt endpoint; server will decrypt and (on padding/ASCII failure)
#    print the full decrypted padded plaintext bytes. We use that to recover key.
payload = (C0 + C0).hex()
got_admin, leaked = choice2(payload)
if got_admin:
    print("[!] Unexpected: got admin immediately")
    print(leaked)
    target.close()
    exit(0)

if not leaked:
    print("[-] No leaked hex returned; aborting.")
    target.close()
    exit(1)

leaked_bytes = bytes.fromhex(leaked)
if len(leaked_bytes) < 2 * block_size:
    print("[-] Leaked data too short:", leaked)
    target.close()
    exit(1)

P0_leaked = leaked_bytes[0:block_size]    # should equal P0
P1_leaked = leaked_bytes[block_size:2*block_size]

print(f"[+] Leaked P0 (from server): {P0_leaked.hex()}")
print(f"[+] Leaked P1 (from server): {P1_leaked.hex()}")

# From CBC decryption of C0||C0:
#   P0_leaked = D(C0) xor IV  = D(C0) xor key
#   but when this C0 was originally produced by encryption of P (with same key/IV),
#   we had D(C0) = P0 xor key
# For C0||C0 decryption the second plaintext block is:
#   P1_leaked = D(C0) xor C0  => D(C0) = P1_leaked xor C0
D_C0 = xor_bytes(P1_leaked, C0)
# Then key = D(C0) xor P0_leaked
recovered_key = xor_bytes(D_C0, P0_leaked)

print(f"[+] Recovered key (hex): {recovered_key.hex()}")

# Quick sanity: check using relationship D(C0) = P0_orig xor key
# (we know original padded first block P0)
if xor_bytes(D_C0, recovered_key) != P0:
    print("[-] Sanity check failed (P0 mismatch). Continuing anyway...")

# 3) Build a ciphertext which decrypts to "admin=true" (so server will print encrypted flag).
target_plain = b"admin=true"
target_plain_padded = pad(target_plain, block_size)
# We need C0_target such that AES.decrypt(C0_target) xor IV = target_plain_block
# => AES.decrypt(C0_target) = target_block xor IV
# Let D_target = target_block xor key
D_target = xor_bytes(target_plain_padded[:block_size], recovered_key)
# Now compute C0_target = AES.encrypt(D_target, key=recovered_key)
cipher_local = AES.new(recovered_key, AES.MODE_ECB)  # single block encrypt
C0_target = cipher_local.encrypt(D_target)

print(f"[+] Crafted ciphertext block that will decrypt to 'admin=true': {C0_target.hex()}")

# Send the single-block ciphertext to server (it will decrypt to "admin=true" and return encrypted flag)
got_admin, flag_enc_hex = choice2(C0_target.hex())
if not got_admin or not flag_enc_hex:
    print("[-] Did not receive flag from server. Response:", flag_enc_hex)
    target.close()
    exit(1)

print(f"[+] Received encrypted flag (hex): {flag_enc_hex}")

# 4) Decrypt the flag locally (server encrypted it using AES-CBC with iv=key)
flag_ct = bytes.fromhex(flag_enc_hex)
cipher_flag = AES.new(recovered_key, AES.MODE_CBC, iv=recovered_key)
flag_padded = cipher_flag.decrypt(flag_ct)
try:
    flag = unpad(flag_padded, block_size).decode()
except:
    # if something odd with padding/decoding, print raw bytes
    print("[!] Unpad/Decode failed; raw decrypted bytes:")
    print(flag_padded.hex())
    flag = None

print("---- FLAG ----")
print(flag)
print("--------------")

try:
    target.close()
except:
    pass
