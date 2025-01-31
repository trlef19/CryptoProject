from Cryptodome.Cipher import DES3, AES
from Cryptodome.Random import get_random_bytes
import base64


# Δημιουργία κλειδιού 168-bit (24 bytes)
def generate_key():
    while True:
        random_key = get_random_bytes(24)  # Παράγει 24 bytes (168 bits)
        try:
            return DES3.adjust_key_parity(random_key)  # Ρύθμιση parity για κλειδί
        except ValueError:
            continue  # Επαναλαμβάνεται αν το κλειδί δεν είναι έγκυρο


# Κρυπτογράφηση δεδομένων με AES-256
def encrypt(data, encryption_key):
    cipher = DES3.new(encryption_key, DES3.MODE_EAX)  # Χρήση του EAX mode
    nonce = cipher.nonce  # Το nonce είναι απαραίτητο για την αποκρυπτογράφηση
    ciphertext = cipher.encrypt(data.encode('utf-8'))
    return base64.b64encode(nonce + ciphertext).decode('utf-8')  # Base64 για ευκολία


# Αποκρυπτογράφηση δεδομένων με AES-256
def decrypt(encrypted_data, decryption_key):
    encrypted_data = base64.b64decode(encrypted_data)  # Αντίστροφη μετατροπή από Base64
    nonce = encrypted_data[:16]  # Το nonce είναι τα πρώτα 16 bytes
    ciphertext = encrypted_data[16:]
    cipher = DES3.new(decryption_key, DES3.MODE_EAX, nonce=nonce)
    return cipher.decrypt(ciphertext).decode('utf-8')


# Παράδειγμα χρήσης
print("Παράδειγμα χρήσης AES-256-168")
key = generate_key()
print(f"Key: {key.hex()}")
plaintext = "Αυτό είναι ένα μυστικό μήνυμα"
encrypted_text = encrypt(plaintext, key)
print(f"Encrypted: {encrypted_text}")
decrypted_text = decrypt(encrypted_text, key)
print(f"Decrypted: {decrypted_text}")
