import hashlib

def sha1_hash(data):
    hasher = hashlib.sha1()
    hasher.update(data.encode())
    return hasher.hexdigest()

# Example
hash_value = sha1_hash("Hello, I'm SHA-512!")
print(f"SHA-512 Hash: {hash_value}")