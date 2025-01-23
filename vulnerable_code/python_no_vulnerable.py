from Cryptodome.Cipher import AES
from Cryptodome.Random import get_random_bytes
from base64 import b64encode

key = get_random_bytes(16)  # AES-128 requires 16 bytes
iv = get_random_bytes(16)   # 16 bytes IV for CBC mode
cipher = AES.new(key, AES.MODE_CBC, iv)

plaintext = "Hello, World!".encode()
ciphertext = cipher.encrypt(plaintext.ljust(16))  # Pad plaintext to 16-byte block size
print(f"AES-CBC Encrypted Ciphertext: {b64encode(ciphertext).decode()}")
