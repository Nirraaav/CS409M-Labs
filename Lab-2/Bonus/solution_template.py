from pwn import *
from Crypto.Util.Padding import pad, unpad

HOST = "0.cloud.chals.io"
PORT = 26665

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


recvuntil("IV: ")
IV = bytes.fromhex(recvline())

recvuntil("Flag: ")
flag_enc = bytes.fromhex(recvline())


def validate_padding(iv_hex: str, ciphertext_hex: str) -> bool:
    recvuntil("validated:\n")
    sendline(ciphertext_hex)
    recvuntil("IV:\n")
    sendline(iv_hex)
    response = recvline()
    valid_padding = ("Valid Padding!" in response)
    return valid_padding


# # ===== YOUR CODE BELOW =====
# BLOCK_SIZE = 16
# blocks = [IV] + [flag_enc[i:i+BLOCK_SIZE] for i in range(0, len(flag_enc), BLOCK_SIZE)]
# plaintext = b''

# print(f"Running padding oracle attack on {len(blocks)-1} blocks...")

# for i in range(1, len(blocks)):
#     c_target, c_prev = blocks[i], blocks[i-1]
#     intermediate = bytearray(BLOCK_SIZE)
    
#     for byte_idx in range(BLOCK_SIZE - 1, -1, -1):
#         pad_val = BLOCK_SIZE - byte_idx
#         padding_suffix = bytes([b ^ pad_val for b in intermediate[byte_idx+1:]])
#         print(padding_suffix)

#         for guess in range(256):
#             # Craft a malicious IV to send to the oracle
#             crafted_iv = b'\x00' * byte_idx + bytes([guess]) + padding_suffix
            
#             if validate_padding(crafted_iv.hex(), c_target.hex()):
#                 intermediate[byte_idx] = guess ^ pad_val
#                 break
#         else:
#             print(f"\nAttack failed: Could not find valid byte for block {i}.")
#             exit()
            
#     decrypted_block = bytes([a ^ b for a, b in zip(intermediate, c_prev)])
#     plaintext += decrypted_block
#     print(f"Block {i}/{len(blocks)-1} decrypted: {decrypted_block.decode('latin-1')}")

# try:
#     final_flag = unpad(plaintext, BLOCK_SIZE)
#     print("\nSuccess! Decryption complete.")
#     print(f"Flag: {final_flag.decode()}")
# except ValueError as e:
#     print(f"\nFailed to unpad the final result: {e}")
#     print(f"Raw decrypted data: {plaintext}")
# # ===== YOUR CODE ABOVE =====

# ===== YOUR CODE BELOW =====
BLOCK_SIZE = 16

import string

priority_order = "abcdefghijklmnopqrstuvwxyz0123456789_{}!"
for char in string.printable:
    if char not in priority_order:
        priority_order += char

priority_bytes = list(priority_order.encode('latin-1'))
for byte_val in range(256):
    if byte_val not in priority_bytes:
        priority_bytes.append(byte_val)

blocks = [IV] + [flag_enc[i:i+BLOCK_SIZE] for i in range(0, len(flag_enc), BLOCK_SIZE)]
plaintext = b''

print(f"Running optimized padding oracle attack on {len(blocks)-1} blocks...")

for i in range(1, len(blocks)):
    c_target, c_prev = blocks[i], blocks[i-1]
    intermediate = bytearray(BLOCK_SIZE)
    
    for byte_idx in range(BLOCK_SIZE - 1, -1, -1):
        pad_val = BLOCK_SIZE - byte_idx
        padding_suffix = bytes([b ^ pad_val for b in intermediate[byte_idx+1:]])
        
        for plaintext_guess_byte in priority_bytes:
            # We know: Plaintext = Intermediate XOR Prev_Ciphertext
            # We need: Intermediate = Guess XOR Padding_Value
            # So: Plaintext = (Guess XOR Padding_Value) XOR Prev_Ciphertext
            # Solving for the 'Guess' we need to send:
            # Guess = Plaintext_Guess XOR Prev_Ciphertext_Byte XOR Padding_Value
            
            guess = plaintext_guess_byte ^ c_prev[byte_idx] ^ pad_val
            
            crafted_iv = b'\x00' * byte_idx + bytes([guess]) + padding_suffix
            
            if validate_padding(crafted_iv.hex(), c_target.hex()):
                intermediate[byte_idx] = guess ^ pad_val
                break
        else:
            print(f"\nAttack failed: Could not find valid byte for block {i}.")
            exit()
            
    decrypted_block = bytes([a ^ b for a, b in zip(intermediate, c_prev)])
    plaintext += decrypted_block
    print(f"Block {i}/{len(blocks)-1} decrypted: {decrypted_block.decode('latin-1')}")

try:
    final_flag = unpad(plaintext, BLOCK_SIZE)
    print(final_flag.decode())
except ValueError as e:
    print(f"Raw decrypted data: {plaintext}")
# ===== YOUR CODE ABOVE =====

target.close()
