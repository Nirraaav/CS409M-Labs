from pwn import *
from Crypto.Util.Padding import pad, unpad
from Crypto.Cipher import AES
from Crypto.Util.strxor import strxor

HOST = "0.cloud.chals.io"
PORT = 12423

# Uncomment the 'process' line below when you want to test locally, uncomment the 'remote' line below when you want to execute your exploit on the server
# target = process(["python3", "./server.py"])
target = remote(HOST, PORT)

def recvuntil(msg):
    resp = target.recvuntil(msg.encode()).decode()
    print(resp)
    return resp

def sendline(msg):
    print(msg)
    target.sendline(msg.encode())

def recvline():
    resp = target.recvline().decode()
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
    if resp == "Invalid parameters! Incorrect padding or Non-ASCII characters detected!":
        recvuntil("hex): ")
        return False, recvline().strip()
    elif resp == "Your parameters have been successfully submitted!":
        return False, ""
    elif resp == "Welcome, admin!":
        recvuntil("flag: ")
        return True, recvline().strip()
        


# ===== YOUR CODE BELOW =====
# Use the function choice1(params) the send your parameters (str) to the server (Choice 1)
# It returns (given that your input was successfully processed) the ciphertext as a hex-string
#
# Use the function choice2(params_enc) to send your encrypted parameters (hex string) to the server (Choice 2)
# It returns a 2-tuple: the first component being a boolean indicating whether you got admin access (True) or not (False), the second compoennt being the hex-string returned by the server (empty string in the case that the server returns nothing)

def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

P = "A=B"
ct_hex = choice1(P)
ct = bytes.fromhex(ct_hex)

block_size = AES.block_size
P_padded = pad(P.encode(), block_size)
P0 = P_padded[:block_size]
C0 = ct[:block_size]

print(f"Obtained C0: {C0.hex()}")
print(f"Known first padded plaintext block (P0): {P0.hex()}")

payload = (C0 + C0).hex()
got_admin, leaked = choice2(payload)

if got_admin or not leaked:
    print(f"Script failed at leak step. Admin: {got_admin}, Leaked: {leaked}")
    target.close()
    exit(1)

leaked_bytes = bytes.fromhex(leaked)
P0_leaked = leaked_bytes[0:block_size]
P1_leaked = leaked_bytes[block_size:2*block_size]

print(f"Leaked P0 (from server): {P0_leaked.hex()}")
print(f"Leaked P1 (from server): {P1_leaked.hex()}")

recovered_key = xor_bytes(xor_bytes(P1_leaked, C0), P0_leaked)

print(f"Recovered key (hex): {recovered_key.hex()}")

target_plain = b"admin=true"
target_plain_padded = pad(target_plain, block_size)
D_target = xor_bytes(target_plain_padded[:block_size], recovered_key)

cipher_local = AES.new(recovered_key, AES.MODE_ECB)
C0_target = cipher_local.encrypt(D_target)

print(f"Crafted ciphertext block for admin access: {C0_target.hex()}")

got_admin, flag_enc_hex = choice2(C0_target.hex())

if not got_admin or not flag_enc_hex:
    print(f"Did not receive flag from server. Response: {flag_enc_hex}")
    target.close()
    exit(1)

print(f"Received encrypted flag (hex): {flag_enc_hex}")

flag_ct = bytes.fromhex(flag_enc_hex)
cipher_flag = AES.new(recovered_key, AES.MODE_CBC, iv=recovered_key)
flag_padded = cipher_flag.decrypt(flag_ct)

try:
    flag = unpad(flag_padded, block_size).decode()
except Exception as e:
    print(f"[!] Unpad/Decode failed: {e}")
    print(f"Raw decrypted bytes: {flag_padded.hex()}")
    flag = "Error decoding flag."

print(flag)
    
# ===== YOUR CODE ABOVE =====

try:
    target.close()
except:
    pass
