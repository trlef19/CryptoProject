from Cryptodome.Cipher import DES
from Cryptodome.Random import get_random_bytes
import base64


# Προσθήκη padding (DES block size = 8 bytes)
def add_padding(data):
    padding_length = 8 - (len(data) % 8)
    return data + (chr(padding_length) * padding_length).encode()


# Αφαίρεση padding μετά την αποκρυπτογράφηση
def remove_padding(data):
    return data[:-ord(data[-1:])]


# Κρυπτογράφηση δεδομένων με DES (CBC mode)
def encrypt(data, encryption_key):
    cipher = DES.new(encryption_key, DES.MODE_CBC)  # CBC mode για περισσότερη ασφάλεια
    iv = cipher.iv  # Αρχικοποίηση vector (IV)
    data = add_padding(data.encode("utf-8"))  # Προσθήκη padding
    ciphertext = cipher.encrypt(data)
    return base64.b64encode(iv + ciphertext).decode("utf-8")  # Base64 για ευκολία αποθήκευσης


# Αποκρυπτογράφηση δεδομένων με DES (CBC mode)
def decrypt(encrypted_data, decryption_key):
    encrypted_data = base64.b64decode(encrypted_data)  # Base64 decode
    iv = encrypted_data[:8]  # Πρώτα 8 bytes είναι το IV
    ciphertext = encrypted_data[8:]
    cipher = DES.new(decryption_key, DES.MODE_CBC, iv)
    decrypted_data = cipher.decrypt(ciphertext)
    return remove_padding(decrypted_data).decode("utf-8")


# Παράδειγμα χρήσης
print("Παράδειγμα χρήσης DES-56")
key =  get_random_bytes(8)  # Παραγωγή τυχαίου κλειδιού
print(f"Key: {key.hex()}")
plaintext = "Αυτό είναι ένα μυστικό μήνυμα"
encrypted_text = encrypt(plaintext, key)
print(f"Encrypted: {encrypted_text}")
decrypted_text = decrypt(encrypted_text, key)
print(f"Decrypted: {decrypted_text}")
