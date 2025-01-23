from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding
import os


def aes_encrypt_decrypt(key_size, plaintext):
    # Generate key and IV
    key = os.urandom(key_size // 32)
    iv = os.urandom(16)

    # Encrypt
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(plaintext.encode()) + padder.finalize()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    # Decrypt
    decryptor = cipher.decryptor()
    unpadder = padding.PKCS7(128).unpadder()
    decrypted_data = decryptor.update(ciphertext) + decryptor.finalize()
    unpadded_data = unpadder.update(decrypted_data) + unpadder.finalize()

    return ciphertext, unpadded_data.decode()


# Example usage for AES-256
ciphertext, plaintext = aes_encrypt_decrypt(256, "Hello, AES!")
print(f"Decrypted: {plaintext}")