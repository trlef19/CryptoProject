# vulnerable_blowfish.py
from Cryptodome.Cipher import Blowfish

key = b'12345678'  # 8-byte key for Blowfish
cipher = Blowfish.new(key, Blowfish.MODE_ECB)
plaintext = b"Hello, World!"
ciphertext = cipher.encrypt(plaintext)
print(f"Blowfish Ciphertext: {ciphertext}")