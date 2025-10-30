from pwn import *
import hashlib
import ecdsa
import random
from Crypto.Util.number import inverse

HOST = "0.cloud.chals.io"
PORT = 32289

# Uncomment the 'process' line below when you want to test locally, uncomment the 'remote' line below when you want to execute your exploit on the server
# target = process(["python", "./server.py"])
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


def point_to_tuple(point):
    return (int(point.x()), int(point.y()))

def tuple_to_point(tup):
    return ecdsa.ellipticcurve.Point(ecdsa.ellipticcurve.CurveFp(ecdsa.NIST256p.curve.p(), ecdsa.NIST256p.curve.a(), ecdsa.NIST256p.curve.b()), tup[0], tup[1])


# -----VARIANT 1-----
recvuntil("Public Key: ")
VARIANT1_PUBKEY = tuple_to_point(eval(recvline().strip()))

# ===== YOUR CODE BELOW =====
# Variables You Have:
#       - VARIANT1_PUBKEY: the public key point used in VARIANT 1 signatures
# Enter the five message (str) you want to get signed in the list 'msgs'

# We only need one signature to recover the key in Variant 1.
msgs = ["get_key_1", "something2", "something3", "something4", "something5"]
# ===== YOUR CODE ABOVE =====

assert len(msgs) == 5
sigs = []
for msg in msgs:
    recvuntil("]: ")
    sendline(msg)
    recvuntil("Signature: ")
    sigs.append(eval(recvline().strip()))
    sigs[-1] = (tuple_to_point(sigs[-1][0]), sigs[-1][1])

recvuntil("Variant 1: ")
challenge_msg_1 = recvline().strip().encode()

# ===== YOUR CODE BELOW =====
# Variables You Have:
#    - VARIANT1_PUBKEY: the public key point used in VARIANT 1 signatures
#    - msgs: the list of messages (str) you had submitted earlier
#    - sigs: list of respective (R, s) VARIANT 1 signatures for each of the messages you had submitted earlier
#    - challenge_msg_1: the message whose VARIANT 1 signature you have to provide
# Set the variable 'R' to the point R of the signature
# Set the variable 's' to the value s of the signature

# Get curve parameters
G = ecdsa.NIST256p.generator
order = G.order()

# -- Recover the Private Key for Variant 1 --
# The nonce 'r' is deterministic and can be computed from public info.
msg_for_key_recovery = msgs[0].encode()
R_oracle, s_oracle = sigs[0]

# Recompute 'r' and 'h' just like the server did for our first message
r_rec = int(hashlib.sha256(msg_for_key_recovery + str(VARIANT1_PUBKEY.x()).encode()).hexdigest(), 16) % order
h_rec = int(hashlib.sha256(str(R_oracle.x()).encode() + str(VARIANT1_PUBKEY.x()).encode() + msg_for_key_recovery).hexdigest(), 16) % order

# Solve for the private key: privkey = (s - r) * h^-1 mod order
h_inv = inverse(h_rec, order)
VARIANT1_PRIVKEY = ((s_oracle - r_rec) * h_inv) % order
log.success(f"Recovered Variant 1 Private Key: {VARIANT1_PRIVKEY}")

# -- Forge the Signature for the Challenge Message --
# Now use the recovered key to sign the challenge message.
r_forge = int(hashlib.sha256(challenge_msg_1 + str(VARIANT1_PUBKEY.x()).encode()).hexdigest(), 16) % order
R = r_forge * G
h_forge = int(hashlib.sha256(str(R.x()).encode() + str(VARIANT1_PUBKEY.x()).encode() + challenge_msg_1).hexdigest(), 16) % order
s = (r_forge + h_forge * VARIANT1_PRIVKEY) % order

log.success("Forged signature for Variant 1")
# ===== YOUR CODE ABOVE =====

recvuntil(")): ")
sendline(f"({point_to_tuple(R)}, {int(s)})")


# -----VARIANT 2-----
recvuntil("Public Key: ")
VARIANT2_PUBKEY = tuple_to_point(eval(recvline().strip()))

# ===== YOUR CODE BELOW =====
# Variables You Have:
#       - VARIANT2_PUBKEY: the public key point used in VARIANT 1 signatures
# Enter the five message (str) you want to get signed in the list 'msgs'

# We need two signatures for messages with the same first half to exploit nonce reuse.
msgA = 'A' * 50 + '1'
msgB = 'A' * 50 + '2'
msgs = [msgA, msgB, "something3", "something4", "something5"]
# ===== YOUR CODE ABOVE =====

assert len(msgs) == 5
sigs = []
for msg in msgs:
    recvuntil("]: ")
    sendline(msg)
    recvuntil("Signature: ")
    sigs.append(eval(recvline().strip()))
    sigs[-1] = (tuple_to_point(sigs[-1][0]), sigs[-1][1])

recvuntil("Variant 2: ")
challenge_msg_2 = recvline().strip().encode()

# ===== YOUR CODE BELOW =====
# Variables You Have:
#    - VARIANT2_PUBKEY: the public key point used in VARIANT 2 signatures
#    - msgs: the list of messages (str) you had submitted earlier
#    - sigs: list of respective (R, s) VARIANT 2 signatures for each of the messages you had submitted earlier
#    - challenge_msg_2: the message whose VARIANT 2 signature you have to provide
# Set the variable 'R' to the point R of the signature
# Set the variable 's' to the value s of the signature

# -- Recover the Private Key for Variant 2 --
# The nonce 'r' depends only on the first half of the message, causing nonce reuse.
R_A, s_A = sigs[0]
R_B, s_B = sigs[1]
assert R_A == R_B, "Nonce reuse failed, R values are different."

# Calculate the 'h' value for each signature
h_A = int(hashlib.sha256(str(R_A.x()).encode() + str(VARIANT2_PUBKEY.x()).encode() + msgs[0].encode()).hexdigest(), 16) % order
h_B = int(hashlib.sha256(str(R_B.x()).encode() + str(VARIANT2_PUBKEY.x()).encode() + msgs[1].encode()).hexdigest(), 16) % order

# Solve for the private key: privkey = (sA - sB) * (hA - hB)^-1 mod order
s_diff = s_A - s_B
h_diff = h_A - h_B
h_diff_inv = inverse(h_diff, order)
VARIANT2_PRIVKEY = (s_diff * h_diff_inv) % order
log.success(f"Recovered Variant 2 Private Key: {VARIANT2_PRIVKEY}")

# -- Forge the Signature for the Challenge Message --
# Now use the recovered key to sign the challenge message.
# The nonce 'r' depends on the private key, so we must use our recovered key to compute it.
msg_half = challenge_msg_2[:len(challenge_msg_2)//2]
r_forge_2 = int(hashlib.sha256(msg_half + str(VARIANT2_PRIVKEY).encode()).hexdigest(), 16) % order
R = r_forge_2 * G
h_forge_2 = int(hashlib.sha256(str(R.x()).encode() + str(VARIANT2_PUBKEY.x()).encode() + challenge_msg_2).hexdigest(), 16) % order
s = (r_forge_2 + h_forge_2 * VARIANT2_PRIVKEY) % order

log.success("Forged signature for Variant 2")
# ===== YOUR CODE ABOVE =====

recvuntil(")): ")
sendline(f"({point_to_tuple(R)}, {int(s)})")

target.interactive()