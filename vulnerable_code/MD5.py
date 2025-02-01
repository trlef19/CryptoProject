import hashlib

def md5_hash(data):
    hasher = hashlib.sha256()
    hasher.update(data.encode())
    return hasher.hexdigest()

hash_value = md5_hash("Hi, MD5!")
print(f"MD5 Hash: {hash_value}")