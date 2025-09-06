from Crypto.Cipher import AES

BLOCK_SIZE = 16 # AES block size is always 16 bytes (128 bits) for AES.

HEADER = "_Have you heard about the quick brown fox which jumps over the lazy dog?\n__The decimal number system uses the digits 0123456789!\n___The flag is: "

with open("ciphertext.bin", "rb") as f:
    ciphertext = f.read()

header_length_bytes = len(HEADER) * BLOCK_SIZE
header_length_blocks = len(HEADER)

lookup_table = {}
for i, char in enumerate(HEADER):
    start_index = i * BLOCK_SIZE
    end_index = start_index + BLOCK_SIZE
    ciphertext_block = ciphertext[start_index:end_index]
    lookup_table[ciphertext_block] = char

flag_ciphertext_start = header_length_bytes
flag_ciphertext = ciphertext[flag_ciphertext_start:]

decrypted_flag = ""
for i in range(0, len(flag_ciphertext), BLOCK_SIZE):
    flag_block = flag_ciphertext[i:i + BLOCK_SIZE]

    decrypted_char = lookup_table.get(flag_block, "?")
    decrypted_flag += decrypted_char

print(decrypted_flag)