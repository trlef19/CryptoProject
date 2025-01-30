import hashlib

def md5_hash(data):
    hasher = hashlib.md5()
    hasher.update(data.encode())
    return hasher.hexdigest()

hash_value = md5_hash("Hello, MD5!")
print(f"MD5 Hash: {hash_value}")