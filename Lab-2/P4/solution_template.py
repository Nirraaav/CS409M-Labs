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
START_BLOCK_INDEX = 30
NUM_BLOCKS_WE_WANT = START_BLOCK_INDEX + 1000
D = b"A" * (NUM_BLOCKS_WE_WANT * BLOCK_SIZE)

inp_enc_hex, outp_enc_hex = send_to_server(D.decode())
inp_enc_bytes = hx(inp_enc_hex)

inp_enc_hex_flag, outp_enc_hex_flag = send_to_server("!flag")
flag_cipher = hx(outp_enc_hex_flag)

num_flag_blocks = ceil(len(flag_cipher) / BLOCK_SIZE)
flag_bytes = bytearray()
for i in range(num_flag_blocks):
    known_ct_block = inp_enc_bytes[(START_BLOCK_INDEX + i)*BLOCK_SIZE : (START_BLOCK_INDEX + i + 1)*BLOCK_SIZE]
    known_pt_block = b"A" * BLOCK_SIZE
    start = i*BLOCK_SIZE
    end = min((i+1)*BLOCK_SIZE, len(flag_cipher))
    flag_ct_block = flag_cipher[start:end]
    K = bytes(a ^ b for a, b in zip(known_ct_block, known_pt_block))
    K_part = K[: end - start]
    plain_block = bytes(a ^ b for a, b in zip(flag_ct_block, K_part))
    flag_bytes.extend(plain_block)

print(flag_bytes.decode('utf-8', errors='ignore'))

# ===== YOUR CODE ABOVE =====

target.close()
