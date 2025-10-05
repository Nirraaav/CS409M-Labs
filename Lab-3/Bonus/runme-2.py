import multiprocessing
from hashlib import md5
from tqdm import tqdm
from Crypto.Util.Padding import pad
from Crypto.Random import get_random_bytes
import os

# --- Hashing Class (Unchanged) ---
class MyCustomHash:
    block_size = 4  # in bytes
    iv = b"\x42" * block_size

    @staticmethod
    def _compress(chain: bytes, block: bytes) -> bytes:
        """The core compression function."""
        return md5(chain + block).digest()[:MyCustomHash.block_size]

# --- Optimized Worker Function for Multiprocessing ---

# Constants for the birthday attack
# For a 32-bit hash (4 bytes * 8 bits), we need about 2^(32/2) = 2^16 iterations.
BIRTHDAY_ITERATIONS = 1 << (MyCustomHash.block_size * 8 // 2)

def find_collision(args: tuple[bytes, bytes]) -> tuple[bytes, bytes, bytes]:
    """
    Finds a collision for two given hash chains using a practical birthday attack.
    This function is designed to be the "unit of work" for each parallel process.
    """
    hash1, hash2 = args
    chain1_rdict = {}

    # 1. Populate a dictionary with outputs from the first hash chain.
    for i in range(BIRTHDAY_ITERATIONS):
        msg_block = int.to_bytes(i, MyCustomHash.block_size, 'little')
        chain_output = MyCustomHash._compress(hash1, msg_block)
        # We only need to store one message block per hash output.
        if chain_output not in chain1_rdict:
            chain1_rdict[chain_output] = msg_block

    # 2. Iterate through the second hash chain until a collision is found.
    i = 0
    while True:
        msg_block2 = int.to_bytes(i, MyCustomHash.block_size, 'little')
        chain_output = MyCustomHash._compress(hash2, msg_block2)
        if chain_output in chain1_rdict:
            msg_block1 = chain1_rdict[chain_output]
            return msg_block1, msg_block2, chain_output
        i += 1

# --- Main Execution Block ---
if __name__ == "__main__":
    # This check is crucial for multiprocessing to work correctly.
    multiprocessing.freeze_support()

    # Diamond Structure Generation
    num_layers = 17
    hblocks_file = "hblocks.data"
    eblocks_file = "eblocks.data"

    hash_blocks = []
    edge_blocks = []

    # Using os.path.exists is more robust than a simple boolean flag.
    if os.path.exists(hblocks_file) and os.path.exists(eblocks_file):
        print("Loading data from cache...")
        with open(hblocks_file, 'r') as f:
            hash_blocks = eval(f.read())
        with open(eblocks_file, 'r') as f:
            edge_blocks = eval(f.read())
    else:
        print("No cache found. Generating diamond structure from scratch...")
        # Initialize data structures
        for i in range(num_layers):
            hash_blocks.append([None] * (1 << (num_layers - 1 - i)))
            if i != num_layers - 1:
                edge_blocks.append([None] * (1 << (num_layers - 1 - i)))

        # Generate the 0th layer (base of the diamond)
        print("Generating base layer (Layer 0)...")
        for idx in range(len(hash_blocks[0])):
            hash_blocks[0][idx] = get_random_bytes(MyCustomHash.block_size)

        # Generate the intermediate layers in parallel
        for layer in range(1, num_layers):
            print(f"\n[+] Generating Layer {layer}:")
            
            # Prepare the list of tasks for the current layer
            tasks = [
                (hash_blocks[layer - 1][idx * 2], hash_blocks[layer - 1][idx * 2 + 1])
                for idx in range(len(hash_blocks[layer]))
            ]

            # Use a multiprocessing pool to execute tasks in parallel
            # The 'with' statement ensures the pool is properly closed.
            num_processes = multiprocessing.cpu_count()
            print(f"Distributing {len(tasks)} tasks across {num_processes} CPU cores...")
            with multiprocessing.Pool(processes=num_processes) as pool:
                # 'imap' processes tasks lazily and works well with tqdm for progress bars.
                results = list(tqdm(pool.imap(find_collision, tasks), total=len(tasks)))

            # Process the results from the parallel execution
            for idx, result in enumerate(results):
                msg_block1, msg_block2, chain_output = result
                hash_blocks[layer][idx] = chain_output
                edge_blocks[layer - 1][idx * 2] = msg_block1
                edge_blocks[layer - 1][idx * 2 + 1] = msg_block2

        # Save the generated data to cache files
        print("\nSaving generated data to cache files...")
        with open(hblocks_file, 'w') as f:
            f.write(str(hash_blocks))
        with open(eblocks_file, 'w') as f:
            f.write(str(edge_blocks))

    print("\n✅ Diamond structure generation complete.")