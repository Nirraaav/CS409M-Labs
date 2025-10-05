from pwn import *
from hashlib import sha256
import string

HOST = "0.cloud.chals.io"
PORT = 18883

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


def get_proof(index : int) -> tuple[int, list[str]]:
    recvuntil(f"-{DATA_LEN-1}: ")
    sendline(str(index))
    recvuntil("Value: ")
    val = int(recvline().strip())
    recvuntil("Proof: ")
    proof = eval(recvline().strip())
    return val, proof


recvuntil("Data Length: ")
DATA_LEN = int(recvline().strip())
recvuntil("Root Hash: ")
ROOT_HASH = recvline().strip()

# ===== YOUR CODE BELOW =====
# You can use the function "get_proof(index : int) -> tuple[int, list[str]]" to retrieve the ASCII value of the character at the specified index and a list of hexstrings of the proof
# Set the data variable to your guess of data (in bytes)
# The variable "DATA_LEN" stores the length of the flag
# The variable "ROOT_HASH" stores the root hash of the Merkle Tree

# --- Brute-force Helper Functions ---

# All possible characters the flag can be made of (as bytes)
POSSIBLE_CHARS_BYTES = [c.encode() for c in string.printable]

# Precompute hashes of single characters for faster lookups
log.info("Pre-computing hashes for brute-force...")
single_char_hash_map = {sha256(c).hexdigest(): c for c in POSSIBLE_CHARS_BYTES}
inner_hash_map = {c: sha256(c).digest() for c in POSSIBLE_CHARS_BYTES}
log.success("Pre-computation complete.")

def find_char_by_hash(target_hash_hex: str) -> bytes:
    """Finds a single character by its hash."""
    return single_char_hash_map.get(target_hash_hex)

def find_char_pair_by_hash(target_hash_hex: str) -> tuple[bytes, bytes]:
    """Finds a pair of characters by the hash of their combined hashes."""
    target_hash_bytes = bytes.fromhex(target_hash_hex)
    for c1 in POSSIBLE_CHARS_BYTES:
        h1 = inner_hash_map[c1]
        for c2 in POSSIBLE_CHARS_BYTES:
            h2 = inner_hash_map[c2]
            combined_hash = sha256(h1 + h2).digest()
            if combined_hash == target_hash_bytes:
                return c1, c2
    return None, None

# --- Main Attack Logic ---

recovered_flag = bytearray(DATA_LEN)

# Loop in steps of 4, making one query per block of 4 characters
for i in range(0, DATA_LEN, 4):
    log.info(f"Querying for index {i} to recover block {i}-{i+3}...")

    # 1. Make the query for the start of the block
    val, proof = get_proof(i)
    
    # 2. The first character is given directly
    char1 = bytes([val])
    recovered_flag[i] = val
    log.info(f"  -> Found char at index {i}: {char1.decode()}")

    # 3. Brute-force the last hash in the proof to get the second character
    hash_of_char2 = proof[-1]
    char2 = find_char_by_hash(hash_of_char2)
    recovered_flag[i+1] = char2[0]
    log.info(f"  -> Found char at index {i+1}: {char2.decode()}")

    # 4. Double brute-force the second-to-last hash to get the next two characters
    hash_of_pair = proof[-2]
    char3, char4 = find_char_pair_by_hash(hash_of_pair)
    recovered_flag[i+2] = char3[0]
    recovered_flag[i+3] = char4[0]
    log.info(f"  -> Found char at index {i+2}: {char3.decode()}")
    log.info(f"  -> Found char at index {i+3}: {char4.decode()}")

data = bytes(recovered_flag)
log.success(f"Successfully recovered the full flag: {data.decode()}")

# ===== YOUR CODE ABOVE =====

recvuntil("(in hex): ")
sendline(data.hex())

recvline()

target.close()