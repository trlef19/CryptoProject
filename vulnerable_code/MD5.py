import hashlib

def md5_hash(data):
    hasher = hashlib.md5()
    hasher.update(data.encode())
    return hasher.hexdigest()

hash_value = md5_hash("Hello, SHA-256!")
print(f"SHA-256 Hash: {hash_value}")