# --- 5. CBC mode με στατικό IV (Προβληματικό) ---
from Cryptodome.Cipher import AES
from Cryptodome.Util.Padding import pad

static_iv = b'1234567812345678'  # Ποτέ μην χρησιμοποιείς στατικό IV!
aes_key = b'1234567890123456'
aes_cipher = AES.new(aes_key, AES.MODE_CBC, static_iv)
aes_ciphertext = aes_cipher.encrypt(pad(b'Weak IV Example', AES.block_size))