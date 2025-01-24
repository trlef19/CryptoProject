from Cryptodome.Cipher import AES
from Cryptodome.Util.Padding import pad, unpad
from Cryptodome.Random import get_random_bytes
import binascii


# Λειτουργία κρυπτογράφησης
def aes_encrypt_cbc(the_key, plain):
    # Δημιουργία τυχαίου IV (32 bytes)
    iv = get_random_bytes(AES.block_size)
    # Δημιουργία αντικειμένου κρυπτογράφησης AES σε CBC mode
    cipher = AES.new(the_key, AES.MODE_CBC, iv)
    # Padding του plaintext στα 32 bytes (block size του AES)
    padded_data = pad(plain.encode('utf-8'), AES.block_size)
    # Κρυπτογράφηση του plaintext
    ciphertext = cipher.encrypt(padded_data)
    # Επιστροφή του IV και του ciphertext (σε hex string)
    return binascii.hexlify(iv + ciphertext).decode('utf-8')


# Λειτουργία αποκρυπτογράφησης
def aes_decrypt_cbc(the_key, ciphertext):
    # Μετατροπή του hex ciphertext σε bytes
    ciphertext_bytes = binascii.unhexlify(ciphertext)
    # Διαχωρισμός του IV και του ciphertext
    iv = ciphertext_bytes[:AES.block_size]  # Τα πρώτα 32 bytes είναι το IV
    actual_ciphertext = ciphertext_bytes[AES.block_size:]  # Το υπόλοιπο είναι το ciphertext
    # Δημιουργία αντικειμένου αποκρυπτογράφησης AES σε CBC mode
    cipher = AES.new(the_key, AES.MODE_CBC, iv)
    # Αποκρυπτογράφηση και αφαίρεση του padding
    decrypted_data = unpad(cipher.decrypt(actual_ciphertext), AES.block_size)
    return decrypted_data.decode('utf-8')


# Το κλειδί πρέπει να είναι 32 bytes για AES-256
key = b'my awesome key1234567890abcdefgh'

plaintext = "Αυτό είναι το μυστικό μήνυμα."
print("Αρχικό μήνυμα:", plaintext)

# Κρυπτογράφηση
encrypted = aes_encrypt_cbc(key, plaintext)
print("Κρυπτογραφημένο:", encrypted)

# Αποκρυπτογράφηση
decrypted = aes_decrypt_cbc(key, encrypted)
print("Αποκρυπτογραφημένο:", decrypted)