from pwn import *
import time
import os

HOST = "0.cloud.chals.io"
PORT = 22320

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


def send_guess(hmac_guess : str) -> int:
    recvuntil("omniscience: ")
    sendline(hmac_guess)
    resp = recvline()
    if "omniscient" in resp:
        recvline()
        return 1
    else:
        return -1


recvuntil("of length ")
msg_len = int(recvuntil(" ")[:-1])

# ===== YOUR CODE BELOW =====
# The variable "msg_len" contains the length of the message that the server is asking for
# Set the message that you want to send to the server (in hex, as str) in the variable "msg"

# The content of the message does not matter, only its length.
# We generate random bytes and convert them to a hex string.
msg = os.urandom(msg_len).hex()

# ===== YOUR CODE ABOVE =====

recvuntil("in hex): ")
sendline(msg)

# ===== YOUR CODE BELOW =====
# Use the function "send_guess(hmac_guess : str) -> int" to send your guess of the first 10 hexchars of the hmac to the server
#   A return value of -1 indicates that your guess was incorrect
#   A return value of 1 indicates the your guess was correct

known_prefix = ""
HEX_CHARS = "0123456789abcdef"
TARGET_LEN = 10

# Iterate 10 times to find all 10 characters of the prefix
for i in range(TARGET_LEN):
    max_duration = -1.0
    best_char = ''

    # Try every possible hex character for the next position
    for char_to_guess in HEX_CHARS:
        # Construct a full 10-character guess.
        # We pad with '0' so the length is always 10.
        current_guess = (known_prefix + char_to_guess).ljust(TARGET_LEN, '0')

        # Measure the time it takes for the server to respond
        start_time = time.time()
        send_guess(current_guess)
        end_time = time.time()

        duration = end_time - start_time
        print(duration)
        # The character that results in the longest delay is the correct one
        if duration > max_duration:
            max_duration = duration
            best_char = char_to_guess

    # Append the correct character to our known prefix
    known_prefix += best_char
    log.info(f"Found character {i + 1}: {best_char}. Current prefix: {known_prefix}")

# After the loop, known_prefix holds the correct 10-character MAC.
# Send the final correct guess to get the flag.
log.success(f"Final 10-character HMAC prefix found: {known_prefix}")
send_guess(known_prefix)

# ===== YOUR CODE ABOVE =====

target.close()