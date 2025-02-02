# --- 1. Χρήση του RC4 (Επισφαλής αλγόριθμος) ---
from Cryptodome.Cipher import ARC4

key = b'ShortKey'  # Το κλειδί είναι μικρό
cipher = ARC4.new(key)
ciphertext = cipher.encrypt(b'Sensitive Data')