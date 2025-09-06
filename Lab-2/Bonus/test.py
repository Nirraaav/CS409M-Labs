from pwn import *
from Crypto.Util.Padding import pad, unpad

HOST = "0.cloud.chals.io"
PORT = 26665

# Uncomment the 'process' line below when you want to test locally, uncomment the 'remote' line below when you want to execute your exploit on the server
target = process(["python3", "./server.py"])
# target = remote(HOST, PORT)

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


BLOCK_SIZE = 16

# Prepend the IV to the ciphertext blocks to form the processing chain.
blocks = [IV] + [flag_enc[i:i+BLOCK_SIZE] for i in range(0, len(flag_enc), BLOCK_SIZE)]

decrypted_flag_bytes = b''
num_blocks = len(blocks) - 1

for i in range(1, len(blocks)):
    c_target = blocks[i]  # The block we are trying to decrypt (C_i)
    c_prev = blocks[i-1]   # The original previous block (C_{i-1})
    
    intermediate_block = bytearray(BLOCK_SIZE)
    
    # Recover plaintext bytes from last to first.
    for byte_index in range(BLOCK_SIZE - 1, -1, -1):
        pad_val = BLOCK_SIZE - byte_index
        crafted_c_prev = bytearray(BLOCK_SIZE) # Manipulated C_{i-1}
        
        # Set the suffix of the crafted block to produce correct padding bytes
        # for the intermediate bytes we have already recovered.
        for j in range(byte_index + 1, BLOCK_SIZE):
            crafted_c_prev[j] = intermediate_block[j] ^ pad_val
            
        found_byte = False
        # Brute-force all 256 possibilities for the target byte.
        for g in range(256):
            crafted_c_prev[byte_index] = g
            
            # The crafted block acts as the IV for the oracle query.
            if validate_padding(bytes(crafted_c_prev).hex(), c_target.hex()):
                found_byte = True
                
                # Calculate the intermediate state byte: I_i[j] = guess ^ pad_val
                intermediate_byte = g ^ pad_val
                intermediate_block[byte_index] = intermediate_byte
                
                # Calculate the original plaintext byte: P_i[j] = I_i[j] ^ C_{i-1}[j]
                plaintext_byte = intermediate_byte ^ c_prev[byte_index]
                break
        
    decrypted_flag_bytes += bytes([plaintext_byte for plaintext_byte in intermediate_block])  # Append the recovered plaintext block
    
# Unpad the final result to get the flag.
final_flag = unpad(decrypted_flag_bytes, BLOCK_SIZE)
print(final_flag.decode())


target.close()
