import os
from Crypto.Cipher import AES

# Read the key and IV from the provided files
with open('key.hex', 'r') as f:
    key_hex = f.read().strip()

with open('iv.hex', 'r') as f:
    iv_hex = f.read().strip()

# Convert hex strings to bytes
key = bytes.fromhex(key_hex)
iv = bytes.fromhex(iv_hex)

# Read the encrypted ciphertext from the file
with open('ciphertext.bin', 'rb') as f:
    ciphertext = f.read()

# Create an AES cipher object in CBC mode
cipher = AES.new(key, AES.MODE_CBC, iv)

# Decrypt the ciphertext
decrypted_data = cipher.decrypt(ciphertext)

# The decrypted data may have padding that needs to be removed.
# PKCS7 padding is common for AES. The last byte indicates the number of padding bytes.
# padding_length = decrypted_data[-1]
padding_length = 1
flag = decrypted_data.decode('utf-8')

# Print the flag
print(f"The flag is: {flag}")
