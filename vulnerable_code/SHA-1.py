import hashlib

def sha1_hash(data):
    hasher = hashlib.sha512()
    hasher.update(data.encode())
    return hasher.hexdigest()

# Example
hash_value = sha1_hash("Hello, I'm SHA-1!")
print(f"SHA-1 Hash: {hash_value}")