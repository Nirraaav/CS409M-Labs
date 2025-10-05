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
# The variable "orginal_mac" contains the MAC digest (as a hex string) of the credentials you were originally assigned
# The variable "iv" contains the IV (as a hex string) used to generate the MAC
# Set the data (in hex) you want to send to Möbius Hacker in the variable "mobius_data"

# Convert hex inputs to bytes
original_mac_bytes = bytes.fromhex(original_mac)
iv_bytes = bytes.fromhex(iv)

# This is the block we want to append to the original data
# It must be padded to the AES block size (16 bytes)
extension_block = pad(b"&admin=true", AES.block_size)

# To forge the MAC for (original_data || extension_block), the final encryption step is:
# E_k(extension_block XOR original_mac)
# We need the oracle to compute this for us.
target_block_to_encrypt = strxor(extension_block, original_mac_bytes)

# The oracle computes MAC(msg) = E_k(msg XOR IV).
# We want the oracle's output to be E_k(target_block_to_encrypt).
# So, we need: msg XOR IV = target_block_to_encrypt
# Therefore, the message we send to the oracle is: msg = target_block_to_encrypt XOR IV
mobius_input_bytes = strxor(target_block_to_encrypt, iv_bytes)
mobius_data = mobius_input_bytes.hex()

# ===== YOUR CODE ABOVE =====

recvuntil("(in hex) > ")
sendline(mobius_data)
recvuntil("(in hex) --> ")
mobius_mac = recvline().strip()

# ===== YOUR CODE BELOW =====
# The variable "orginal_mac" contains the MAC digest (as a hex string) of the credentials you were originally assigned
# The variable "iv" contains the IV (as a hex string) used to generate the MAC
# The variable "mobius_mac" contains the MAC digest (as a hex string) of the message you sent to Möbius Hacker
# Set the credetials to be sent to the server in the variables "creds"
# Set the mac to be sent to the server in the variable "forged_mac"

# The original data from the server script
original_data = b"user=cs409mlearner&password=V3ry$3cur3p455"

# The forged credentials are the original data (padded) plus our extension block
padded_original_data = pad(original_data, AES.block_size)
forged_credentials_bytes = padded_original_data + extension_block
creds = forged_credentials_bytes.hex()

# The MAC we got from the oracle is the valid MAC for our forged credentials
forged_mac = mobius_mac

# ===== YOUR CODE ABOVE =====

recvuntil("idenitity credentials to access the system (in hex): ")
sendline(creds)

recvuntil("MAC of your credentials (in hex): ")
sendline(forged_mac)

recvline()
recvline()

target.close()