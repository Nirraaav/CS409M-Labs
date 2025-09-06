import os
from Crypto.Cipher import AES

with open('key.hex', 'r') as f:
    key_hex = f.read().strip()

with open('iv.hex', 'r') as f:
    iv_hex = f.read().strip()

key = bytes.fromhex(key_hex)
iv = bytes.fromhex(iv_hex)

with open('ciphertext.bin', 'rb') as f:
    ciphertext = f.read()

cipher = AES.new(key, AES.MODE_CBC, iv)
decrypted_data = cipher.decrypt(ciphertext)
flag = decrypted_data.decode('utf-8')
print(flag)