from Cryptodome.Cipher import DES

key = b'8bytekey'
data = b'SecretMsg'
cipher = DES.new(key, DES.MODE_ECB)

encrypted = cipher.encrypt(data.ljust(16))
print(f"Encrypted: {encrypted}")

decrypted = cipher.decrypt(encrypted).strip()
print(f"Decrypted: {decrypted}")
