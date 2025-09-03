from Crypto.Cipher import AES

# AES block size is always 16 bytes (128 bits) for AES.
BLOCK_SIZE = 16

HEADER = "_Have you heard about the quick brown fox which jumps over the lazy dog?\n__The decimal number system uses the digits 0123456789!\n___The flag is: "

# 1. Read the ciphertext from the provided file
with open("ciphertext.bin", "rb") as f:
    ciphertext = f.read()

# 2. Calculate the length of the header in blocks and bytes
header_length_bytes = len(HEADER) * BLOCK_SIZE
header_length_blocks = len(HEADER)

# 3. Create a lookup table (character -> ciphertext block) using the known header
lookup_table = {}
for i, char in enumerate(HEADER):
    start_index = i * BLOCK_SIZE
    end_index = start_index + BLOCK_SIZE
    # Get the corresponding ciphertext block for the current character
    ciphertext_block = ciphertext[start_index:end_index]
    lookup_table[ciphertext_block] = char

# 4. Decrypt the flag by looking up each ciphertext block
flag_ciphertext_start = header_length_bytes
flag_ciphertext = ciphertext[flag_ciphertext_start:]

decrypted_flag = ""
# Iterate through the flag ciphertext blocks, each of size BLOCK_SIZE
for i in range(0, len(flag_ciphertext), BLOCK_SIZE):
    flag_block = flag_ciphertext[i:i + BLOCK_SIZE]

    # Look up the block in our lookup table
    # The get() method returns a default value if the key is not found,
    # which can happen if there are characters not present in the HEADER.
    # In this case, we'll assume a placeholder for a smooth solution.
    decrypted_char = lookup_table.get(flag_block, "?")
    decrypted_flag += decrypted_char

print(f"The flag is: {decrypted_flag}")
