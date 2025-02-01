from Cryptodome.Cipher import Blowfish
from Cryptodome.Random import get_random_bytes
from Cryptodome.Cipher import DES3, AES
import base64


# Δημιουργία τυχαίου κλειδιού (16 bytes για ασφάλεια)
def generate_key():
    return get_random_bytes(16)  # 128-bit κλειδί


# Προσθήκη padding για να είναι μήκος πολλαπλάσιο των 8 bytes (Blowfish block size)
def add_padding(data):
    padding_length = 8 - (len(data) % 8)
    return data + (b"\x00" * padding_length)  # Χρησιμοποιούμε null bytes ως padding


# Αφαίρεση padding μετά την αποκρυπτογράφηση
def remove_padding(data):
    return data.rstrip(b"\x00")


# Κρυπτογράφηση δεδομένων με Blowfish (CBC mode)
def encrypt(data, encryption_key):
    cipher = Blowfish.new(encryption_key, Blowfish.MODE_CBC)  # CBC mode για περισσότερη ασφάλεια
    iv = cipher.iv  # Αρχικοποίηση vector (IV)

    data = add_padding(data.encode("utf-8"))  # Προσθήκη padding
    ciphertext = cipher.encrypt(data)

    return base64.b64encode(iv + ciphertext).decode("utf-8")  # Base64 για ευκολία


# Αποκρυπτογράφηση δεδομένων με Blowfish (CBC mode)
def decrypt(encrypted_data, decryption_key):
    encrypted_data = base64.b64decode(encrypted_data)  # Base64 decode
    iv = encrypted_data[:8]  # Πρώτα 8 bytes είναι το IV
    ciphertext = encrypted_data[8:]

    cipher = Blowfish.new(decryption_key, Blowfish.MODE_CBC, iv)
    decrypted_data = cipher.decrypt(ciphertext)

    return remove_padding(decrypted_data).decode("utf-8")  # Αφαίρεση padding


# Παράδειγμα χρήσης
print("Παράδειγμα χρήσης Blowfish")
key = generate_key()
print(f"Κλειδί: {key.hex()}")
plaintext = "Αυτό είναι ένα μυστικό μήνυμα"
encrypted_text = encrypt(plaintext, key)
print(f"Κρυπτογραφημένο: {encrypted_text}")
decrypted_text = decrypt(encrypted_text, key)
print(f"Αποκρυπτογραφημένο: {decrypted_text}")
