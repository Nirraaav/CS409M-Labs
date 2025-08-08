from pwn import *

HOST = "0.cloud.chals.io"
PORT = 10779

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


# ===== YOUR CODE BELOW =====


plaintext_bytes = b"\x00" * 10000
payload = plaintext_bytes.hex()

# ===== YOUR CODE ABOVE =====


recvuntil("string: ")
sendline(payload)

for level in range(100):
    recvuntil("c1: ")
    c1 = recvline().strip()

    recvuntil("c2: ")
    c2 = recvline().strip()
    
    recvuntil("c1 or c2: ")

    # ===== YOUR CODE BELOW =====
    # Write code here to decide whether to send c1 or c2
    # The variable c1 (which is of type str) contains the hex-encoded version of c1 returned by the server
    # The variable c2 (which is of type str) contains the hex-encoded version of c2 returned by the server

    c1_bytes = bytes.fromhex(c1)
    c2_bytes = bytes.fromhex(c2)

    def has_zero_byte(cipher: bytes) -> bool:
        return any(b == 0x00 for b in cipher)

    # If a ciphertext contains 0x00, it's random.
    if has_zero_byte(c1_bytes):
        guess = 2  # c2 is the real encryption
    elif has_zero_byte(c2_bytes):
        guess = 1  # c1 is the real encryption
    else:
        # Both are clean, can't tell — guess randomly (but this is rare)
        guess = 1

    # guess = 2 # TODO: Set guess to 1 or 2 accordingly if you think the correct answer is c1 vs. c2 respectively
    # ===== YOUR CODE ABOVE =====

    sendline(f"c{guess}")

recvall()
target.close()
