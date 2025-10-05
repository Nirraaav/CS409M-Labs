import os
import pickle
from hashlib import md5
from multiprocessing import Pool, cpu_count
from tqdm import tqdm

# --- Configuration ---
BLOCK_SIZE = 4
IV = b"\x42" * BLOCK_SIZE
K = 14  # Diamond structure parameter. k=14 provides a good balance.
NUM_LEAVES = 1 << K
H_MINUS_1 = b'\x00' * BLOCK_SIZE
BIRTHDAY_N = 1 << (32 // 2) # For 32-bit hash, we need 2^16 trials

def _compress(chain, block):
    return md5(chain + block).digest()[:BLOCK_SIZE]

def find_collision(args):
    """Finds m1, m2 such that compress(c1, m1) == compress(c2, m2)"""
    c1, c2 = args
    hashes = {}
    # Generate hashes from the first chain value
    for i in range(BIRTHDAY_N):
        m1 = i.to_bytes(BLOCK_SIZE, 'little')
        h = _compress(c1, m1)
        hashes[h] = m1
    
    # Find a match from the second chain value
    j = 0
    while True:
        m2 = j.to_bytes(BLOCK_SIZE, 'little')
        h = _compress(c2, m2)
        if h in hashes:
            m1 = hashes[h]
            return c1, m1, c2, m2, h
        j += 1

def build_diamond():
    """Builds and saves the diamond structure data."""
    filepath = f'diamond_k{K}-new.pkl'
    if os.path.exists(filepath):
        print(f"Loading precomputed diamond structure from {filepath}...")
        with open(filepath, 'rb') as f:
            return pickle.load(f)

    print(f"Building diamond structure for k={K}. This will take a significant amount of time...")
    
    diamond_nodes = set()
    diamond_path = {}  # Maps: child_hash -> (parent_hash, message_block)

    # Level 0: Generate leaf nodes from a common ancestor
    print("Generating level 0...")
    level_nodes = []
    for i in tqdm(range(NUM_LEAVES)):
        m = i.to_bytes(BLOCK_SIZE, 'little')
        h = _compress(H_MINUS_1, m)
        level_nodes.append(h)
        diamond_nodes.add(h)

    # Subsequent levels: Pair up nodes and find collisions to form the next level
    for level in range(K):
        print(f"Building level {level + 1}/{K}...")
        num_pairs = len(level_nodes) // 2
        tasks = [(level_nodes[2 * i], level_nodes[2 * i + 1]) for i in range(num_pairs)]
        
        next_level_nodes = [None] * num_pairs
        
        with Pool(processes=cpu_count()) as pool:
            results = list(tqdm(pool.imap_unordered(find_collision, tasks), total=num_pairs))

        for (c1, m1, c2, m2, h_collision) in results:
            # Find the correct index in the next level (since imap_unordered is used)
            original_idx1 = level_nodes.index(c1)
            original_idx2 = level_nodes.index(c2)
            pair_idx = min(original_idx1, original_idx2) // 2

            next_level_nodes[pair_idx] = h_collision
            diamond_nodes.add(h_collision)
            diamond_path[c1] = (h_collision, m1)
            diamond_path[c2] = (h_collision, m2)

        level_nodes = next_level_nodes

    h_root = level_nodes[0]
    print(f"Diamond construction complete. Root hash: {h_root.hex()}")

    data_to_save = {'k': K, 'h_root': h_root, 'diamond_nodes': diamond_nodes, 'diamond_path': diamond_path}
    with open(filepath, 'wb') as f:
        pickle.dump(data_to_save, f)
    print(f"Diamond structure saved to {filepath}")
    return data_to_save

if __name__ == "__main__":
    build_diamond()