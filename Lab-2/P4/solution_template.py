from pwn import *
from Crypto.Cipher import AES
from Crypto.Util.strxor import strxor

HOST = "0.cloud.chals.io"
PORT = 26854

# Uncomment the 'process' line below when you want to test locally, uncomment the 'remote' line below when you want to execute your exploit on the server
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
    resp = target.recvline().decode()
    print(resp)
    return resp

def recvall():
    resp = target.recvall().decode()
    print(resp)
    return resp


def send_to_server(input: str) -> (str, str):
    recvuntil("$ ")
    sendline(input)
    recvuntil("Encrypted Input (hex): ")
    inp_enc = recvline().strip()
    recvuntil("Encrypted Output (hex): ")
    outp_enc = recvline().strip()
    return (inp_enc, outp_enc)


# ===== YOUR CODE BELOW =====

from math import ceil
from binascii import unhexlify

def hx(s):
    return unhexlify(s.strip())

BLOCK_SIZE = 16
start_block_index = 30
number_block_needed = start_block_index + 100
known_plaintext = "A" * (number_block_needed * BLOCK_SIZE)

c1_hex, _ = send_to_server(known_plaintext)
c1_bytes = hx(c1_hex)

_, c2_hex = send_to_server("!flag")
c2_bytes = hx(c2_hex)

num_flag_blocks = ceil(len(c2_bytes) / BLOCK_SIZE)
flag_bytes = bytearray()

for i in range(num_flag_blocks):
    c1_block_start = (start_block_index + i) * BLOCK_SIZE
    c1_block_end = c1_block_start + BLOCK_SIZE
    c1_block = c1_bytes[c1_block_start:c1_block_end]
    
    p1_block = b"A" * BLOCK_SIZE
    
    keystream_block = bytes(a ^ b for a, b in zip(c1_block, p1_block))
    
    c2_block_start = i * BLOCK_SIZE
    c2_block_end = min((i + 1) * BLOCK_SIZE, len(c2_bytes))
    c2_block = c2_bytes[c2_block_start:c2_block_end]
    
    keystream_part = keystream_block[:len(c2_block)]
    plain_block = bytes(a ^ b for a, b in zip(c2_block, keystream_part))
    
    flag_bytes.extend(plain_block)

print(flag_bytes.decode('utf-8', errors='ignore'))
# ===== YOUR CODE ABOVE =====

target.close()
