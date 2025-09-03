from pwn import *
from Crypto.Cipher import AES
from Crypto.Util.strxor import strxor

HOST = "0.cloud.chals.io"
PORT = 26854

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


def send_to_server(input: str) -> (str, str):
    recvuntil("$ ")
    sendline(input)
    recvuntil("Encrypted Input (hex): ")
    inp_enc = recvline().strip()
    recvuntil("Encrypted Output (hex): ")
    outp_enc = recvline().strip()
    return (inp_enc, outp_enc)


# ===== YOUR CODE BELOW =====
# Use the send_to_server(input) function to send your input (str) to the server
# It returns a 2-tuple of strings as output: the first component being the encrypted input (hex-string), the second component being the encrypted output (hex-string)

# Step 1: Send a long, known plaintext to the server to establish a keystream difference baseline.
# The length of the plaintext needs to be longer than the flag.
payload = b'A' * 64
inp_enc_payload, outp_enc_payload = send_to_server(payload.decode())

# Calculate the XOR difference between the two ciphertexts.
# This represents the XOR difference between the two keystreams.
# keystream_diff = (payload XOR K1) XOR (payload XOR K2) = K1 XOR K2
keystream_diff = strxor(bytes.fromhex(inp_enc_payload), bytes.fromhex(outp_enc_payload))

# Step 2: Send the '!flag' command to get the encrypted flag.
inp_enc_flag_req, outp_enc_flag = send_to_server("!flag")

# Step 3: Exploit the keystream difference to recover the flag.
# We know that (inp_enc_flag_req XOR outp_enc_flag) = ('!flag' XOR FLAG) XOR keystream_diff
# Therefore, ('!flag' XOR FLAG) = (inp_enc_flag_req XOR outp_enc_flag) XOR keystream_diff
# And FLAG = '!flag' XOR ('!flag' XOR FLAG)
#
# We need to truncate the keystream_diff to the length of the encrypted flag, as the key streams
# would be different lengths depending on the plaintext length.
# This is a key detail. The server truncates the keystream to the length of the plaintext.
# The `strxor` function from the library handles this automatically.

# Calculate the XOR of the two ciphertexts from the flag request.
flag_cipher_xor = strxor(bytes.fromhex(inp_enc_flag_req), bytes.fromhex(outp_enc_flag))

# XOR this result with the known keystream difference to get '!flag' XOR FLAG
plaintext_xor_flag = strxor(flag_cipher_xor, keystream_diff)

# XOR the result with '!flag' to recover the FLAG
flag = strxor(b'!flag', plaintext_xor_flag)

# Print the retrieved flag
print(f"\nFlag: {flag.decode('utf-8')}")


# ===== YOUR CODE ABOVE =====

target.close()
