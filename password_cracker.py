import hashlib
import itertools
import string
import argparse
from concurrent.futures import ThreadPoolExecutor
from tqdm import tqdm

def check_hash(password, hash_fn, target_hash):
    return hash_fn(password.encode()).hexdigest() == target_hash

def generate_passwords(chars, min_length, max_length):
    for length in range(min_length, max_length + 1):
        for combo in itertools.product(chars, repeat=length):
            yield ''.join(combo)

def crack_hash(target_hash, hash_type, wordlist=None, min_length=1, max_length=4):
    try:
        hash_fn = getattr(hashlib, hash_type)
    except AttributeError:
        print(f"Invalid hash type: {hash_type}")
        return None

    if wordlist:
        with open(wordlist, "r") as f:
            candidates = [line.strip() for line in f]
    else:
        chars = string.ascii_letters + string.digits
        candidates = generate_passwords(chars, min_length, max_length)

    with ThreadPoolExecutor(max_workers=4) as executor:
        futures = []
        with tqdm(total=len(candidates) if wordlist else None, desc="Cracking") as pbar:
            for pwd in candidates:
                future = executor.submit(check_hash, pwd, hash_fn, target_hash)
                if future.result():
                    print(f"\nPassword found: {pwd}")
                    return pwd
                pbar.update(1)
    print("Password not found.")
    return None

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Password Cracker")
    parser.add_argument("hash", help="Target hash")
    parser.add_argument("--wordlist", "-w", help="Path to wordlist file")
    parser.add_argument("--hash_type", "-t", default="md5", help="Hash algorithm (md5, sha1, sha256, etc.)")
    parser.add_argument("--min_length", type=int, default=1, help="Minimum password length for generation")
    parser.add_argument("--max_length", type=int, default=4, help="Maximum password length for generation")

    args = parser.parse_args()
    crack_hash(args.hash, args.hash_type, args.wordlist, args.min_length, args.max_length)
