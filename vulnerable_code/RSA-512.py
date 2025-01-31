from Cryptodome.PublicKey import RSA
from Cryptodome.Cipher import PKCS1_OAEP
import base64


# Δημιουργία κλειδιών RSA
def generate_rsa_keys(key_size):
    key = RSA.generate(key_size)
    private = key.export_key()
    public = key.publickey().export_key()
    return private, public


# Κρυπτογράφηση με RSA
def encrypt_rsa(data, public):
    recipient_key = RSA.import_key(public)
    cipher_rsa = PKCS1_OAEP.new(recipient_key)
    encrypted_data = cipher_rsa.encrypt(data.encode("utf-8"))
    return base64.b64encode(encrypted_data).decode("utf-8")


# Αποκρυπτογράφηση με RSA
def decrypt_rsa(encrypted_data, private):
    encrypted_data = base64.b64decode(encrypted_data)
    private = RSA.import_key(private)
    cipher_rsa = PKCS1_OAEP.new(private)
    decrypted_data = cipher_rsa.decrypt(encrypted_data)
    return decrypted_data.decode("utf-8")


# Επιλογή μεγέθους κλειδιού
key_bit_length = 512

# Δημιουργία ζεύγους κλειδιών
try:
    private_key, public_key = generate_rsa_keys(key_bit_length)
except ValueError as e:
    print(f" Σφάλμα: {e}")
    exit()

print(f"Δημιουργήθηκε RSA {key_bit_length}-bit")
print(f"Δημόσιο κλειδί:\n{public_key.decode()}\n")
print(f"Ιδιωτικό κλειδί:\n{private_key.decode()}\n")

# Δεδομένα προς κρυπτογράφηση
plaintext = "Αυτό είναι ένα μυστικό μήνυμα"

# Κρυπτογράφηση
encrypted_text = encrypt_rsa(plaintext, public_key)
print(f"Encrypted: {encrypted_text}")

# Αποκρυπτογράφηση
decrypted_text = decrypt_rsa(encrypted_text, private_key)
print(f"Decrypted: {decrypted_text}")
