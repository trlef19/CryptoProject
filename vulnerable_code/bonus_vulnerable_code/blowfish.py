from Cryptodome.Cipher import Blowfish
from Cryptodome.Util.Padding import pad

blowfish_key = b'16bit_key'  # Πολύ μικρό κλειδί (πρέπει να είναι τουλάχιστον 128 bits)
print(f"Blowfish key: {blowfish_key}")
bf_cipher = Blowfish.new(blowfish_key, Blowfish.MODE_ECB)
bf_ciphertext = bf_cipher.encrypt(pad(b'Vulnerable Text', Blowfish.block_size))
print(f"Blowfish ciphertext: {bf_ciphertext}")