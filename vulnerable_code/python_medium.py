# vulnerable_aes_ecb.py
from Cryptodome.Cipher import AES

key = b'1234567890123456'  # 16-byte key for AES-128
cipher = AES.new(key, AES.MODE_ECB)
plaintext = b"Hello, World!"
ciphertext = cipher.encrypt(plaintext)
print(f"AES-ECB Ciphertext: {ciphertext}")