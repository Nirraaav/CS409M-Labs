from pwn import *
from hashlib import md5
from Crypto.Util.Padding import pad
import pickle
from tqdm import tqdm

HOST = "0.cloud.chals.io"
PORT = 25097

target = remote(HOST, PORT)

# ===== LightHash implementation (must match server) =====
class LightHash:
    block_size = 4
    iv = b"\x42" * block_size

    @staticmethod
    def _compress(chain: bytes, block: bytes) -> bytes:
        return md5(chain + block).digest()[:LightHash.block_size]

    @staticmethod
    def process_blocks(initial_chain, data_blocks):
        chain = initial_chain
        for block in data_blocks:
            chain = LightHash._compress(chain, block)
        return chain

# ===== Load Precomputed Data =====
K = 14 # Must match the precomputation file
print(f"Loading precomputed diamond_k{K}-new.pkl...")
with open(f'diamond_k{K}-new.pkl', 'rb') as f:
    diamond_data = pickle.load(f)
h_root = diamond_data['h_root']
diamond_nodes = diamond_data['diamond_nodes']
diamond_path = diamond_data['diamond_path']
print("Data loaded successfully.")

# ===== Calculate Target Hash =====
# A message with length multiple of 4 gets a b'\x04\x04\x04\x04' padding block.
M_pad = (LightHash.block_size).to_bytes(1, 'big') * LightHash.block_size
target_hash_bytes = LightHash._compress(h_root, M_pad)
target_hash_hex = target_hash_bytes.hex()
print(f"Calculated Target Hash: {target_hash_hex}")

# ===== Send Target Hash =====
target.recvuntil(b"Give me your target hash (in hex): ")
target.sendline(target_hash_hex.encode())

# ===== Main Exploit Logic =====
def get_cpft_message(prefix: bytes) -> bytes:
    # 1. Bridge: Align prefix to a block boundary
    rem = len(prefix) % LightHash.block_size
    bridge_len = (LightHash.block_size - rem) % LightHash.block_size
    bridge = b'\x00' * bridge_len
    p_aligned = prefix + bridge

    # 2. Process aligned prefix to get intermediate chain value
    p_blocks = [p_aligned[i:i+LightHash.block_size] for i in range(0, len(p_aligned), LightHash.block_size)]
    c_after_prefix = LightHash.process_blocks(LightHash.iv, p_blocks)

    # 3. Link to diamond by finding a message block that hashes to a known node
    m_link, h_link = None, None
    for i in range(1 << 20): # Set a reasonable limit
        m_try = i.to_bytes(LightHash.block_size, 'little')
        h_try = LightHash._compress(c_after_prefix, m_try)
        if h_try in diamond_nodes:
            m_link, h_link = m_try, h_try
            break
    
    if m_link is None:
        raise Exception("Could not find a link to the diamond structure.")

    # 4. Construct path from the link node to the root
    m_path_list = []
    curr_h = h_link
    while curr_h != h_root:
        parent_h, msg_block = diamond_path[curr_h]
        m_path_list.append(msg_block)
        curr_h = parent_h
    m_path = b''.join(m_path_list)

    # 5. Assemble final message
    suffix = bridge + m_link + m_path
    message = prefix + suffix
    return message

# ===== Interact with Server for 100 Trials =====
NUM_TRIALS = 100
for i in tqdm(range(NUM_TRIALS), desc="Solving trials"):
    target.recvuntil(b"Custom Prefix: ")
    custom_prefix = bytes.fromhex(target.recvline().strip().decode())
    target.recvuntil(b"Enter your message: ")
    
    message = get_cpft_message(custom_prefix)
    target.sendline(message.hex().encode())

target.interactive()