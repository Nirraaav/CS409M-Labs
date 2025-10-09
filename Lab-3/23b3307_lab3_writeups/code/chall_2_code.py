from pwn import *
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Util.strxor import strxor

HOST = "0.cloud.chals.io"
PORT = 30033

# Uncomment the 'process' line below when you want to test locally, uncomment the 'remote' line below when you want to execute your exploit on the server
# target = process(["python3", "./server.py"])
target = remote(HOST, PORT)

def recvuntil(msg):
    resp = target.recvuntil(msg.encode()).decode()
    print(resp, end='')
    return resp

def sendline(msg):
    print(msg)
    target.sendline(msg.encode())

def recvline():
    resp = target.recvline().decode()
    print(resp, end='')
    return resp

def recvall():
    resp = target.recvall().decode()
    print(resp, end='')
    return resp


recvuntil("originally assigned: ")
original_mac = recvline().strip()
recvuntil("secret: ")
iv = recvline().strip()

# ===== YOUR CODE BELOW =====
original_mac_bytes = bytes.fromhex(original_mac)
iv_bytes = bytes.fromhex(iv)

extension_block = pad(b"&admin=true", AES.block_size)
target_block_to_encrypt = strxor(extension_block, original_mac_bytes)

mobius_input_bytes = strxor(target_block_to_encrypt, iv_bytes)
mobius_data = mobius_input_bytes.hex()

# ===== YOUR CODE ABOVE =====

recvuntil("(in hex) > ")
sendline(mobius_data)
recvuntil("(in hex) --> ")
mobius_mac = recvline().strip()

# ===== YOUR CODE BELOW =====
original_data = b"user=cs409mlearner&password=V3ry$3cur3p455"

padded_original_data = pad(original_data, AES.block_size)
forged_credentials_bytes = padded_original_data + extension_block
creds = forged_credentials_bytes.hex()

forged_mac = mobius_mac

# ===== YOUR CODE ABOVE =====

recvuntil("idenitity credentials to access the system (in hex): ")
sendline(creds)

recvuntil("MAC of your credentials (in hex): ")
sendline(forged_mac)

recvline()
recvline()

target.close()