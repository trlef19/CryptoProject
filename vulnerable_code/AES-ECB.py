from Cryptodome.Cipher import AES
from Cryptodome.Util.Padding import pad, unpad
import binascii


# Λειτουργία κρυπτογράφησης
def aes_encrypt_ecb(the_key, plain):
    # Δημιουργία αντικειμένου κρυπτογράφησης AES σε ECB mode
    cipher = AES.new(the_key, AES.MODE_ECB)
    # Padding του plaintext στα 16 bytes (block size του AES)
    padded_data = pad(plain.encode('utf-8'), AES.block_size)
    # Κρυπτογράφηση του plaintext
    ciphertext = cipher.encrypt(padded_data)
    return binascii.hexlify(ciphertext).decode('utf-8')  # Επιστροφή σε hex string


# Λειτουργία αποκρυπτογράφησης
def aes_decrypt_ecb(the_key, ciphertext):
    # Μετατροπή του hex ciphertext σε bytes
    ciphertext_bytes = binascii.unhexlify(ciphertext)
    # Δημιουργία αντικειμένου αποκρυπτογράφησης AES σε ECB mode
    cipher = AES.new(the_key, AES.MODE_ECB)
    # Αποκρυπτογράφηση και αφαίρεση του padding
    decrypted_data = unpad(cipher.decrypt(ciphertext_bytes), AES.block_size)
    return decrypted_data.decode('utf-8')


# Το κλειδί πρέπει να είναι 16 bytes για AES-128
key = b'very awesome key'

plaintext = "Αυτό είναι το μυστικό μήνυμα."
print("Αρχικό μήνυμα:", plaintext)

# Κρυπτογράφηση
encrypted = aes_encrypt_ecb(key, plaintext)
print("Κρυπτογραφημένο:", encrypted)

# Αποκρυπτογράφηση
decrypted = aes_decrypt_ecb(key, encrypted)
print("Αποκρυπτογραφημένο:", decrypted)
