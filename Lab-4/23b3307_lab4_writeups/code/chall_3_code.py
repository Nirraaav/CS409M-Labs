from pwn import *
import hashlib
import ecdsa
import random
from Crypto.Util.number import inverse

HOST = "0.cloud.chals.io"
PORT = 30071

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


recvuntil("Message 1: ")
msg1 = recvline().strip()

recvuntil("r = ")
r_1 = int(recvline().strip())
recvuntil("s = ")
s_1 = int(recvline().strip())

recvuntil("Message 2: ")
msg2 = recvline().strip()

recvuntil("r = ")
r_2 = int(recvline().strip())
recvuntil("s = ")
s_2 = int(recvline().strip())


# ===== YOUR CODE BELOW =====
# Enter the decimal form of the recovered nonce in the variable 'nonce_rec'
# Enter the decimal form of the recovered private key in the variable 'privkey_rec'

# Get the parameters for the SECP256k1 curve used by the server
curve = ecdsa.SECP256k1
order = curve.generator.order()

# Calculate the SHA256 hashes of the messages
h1 = int(hashlib.sha256(msg1.encode()).hexdigest(), 16)
h2 = int(hashlib.sha256(msg2.encode()).hexdigest(), 16)

# Recover the nonce k
# k = (h1 - h2) * modInverse(s1 - s2) mod order
s_diff = s_1 - s_2
h_diff = h1 - h2
s_diff_inv = inverse(s_diff, order)
nonce_rec = (h_diff * s_diff_inv) % order

# Recover the private key using the recovered nonce k
# private_key = (s1 * k - h1) * modInverse(r1) mod order
r_inv = inverse(r_1, order)
privkey_rec = ((s_1 * nonce_rec - h1) * r_inv) % order
# ===== YOUR CODE ABOVE =====


recvuntil("Enter recovered nonce (as decimal): ")
sendline(str(nonce_rec))
recvuntil("Enter recvoered private_key (as decimal): ")
sendline(str(privkey_rec))

recvline()
recvline()
target.close()