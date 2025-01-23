import hashlib

def sha256_hash(data):
    hasher = hashlib.sha256()
    hasher.update(data.encode())
    return hasher.hexdigest()

# Example
hash_value = sha256_hash("Hello, SHA-256!")
print(f"SHA-256 Hash: {hash_value}")