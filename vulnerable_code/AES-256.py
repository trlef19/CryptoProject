from Cryptodome.Cipher import AES
from Cryptodome.Util.Padding import pad, unpad
import base64

def aes_encrypt_ecb(key, plaintext):
    cipher = AES.new(key, AES.MODE_ECB)
    padded_data = pad(plaintext.encode(), AES.block_size)
    encrypted_data = cipher.encrypt(padded_data)
    return base64.b64encode(encrypted_data).decode()

def aes_decrypt_ecb(key, encrypted_text):
    cipher = AES.new(key, AES.MODE_ECB)
    encrypted_data = base64.b64decode(encrypted_text)
    decrypted_data = unpad(cipher.decrypt(encrypted_data), AES.block_size)
    return decrypted_data.decode()

if __name__ == "__main__":
    # 16-byte (256-bit) key
    key = b'1234567890abcdef1234567890abcdef'

    plaintext = "Hello, AES-256 ECB!"
    print(f"Original Text: {plaintext}")

    encrypted_text = aes_encrypt_ecb(key, plaintext)
    print(f"Encrypted Text: {encrypted_text}")

    decrypted_text = aes_decrypt_ecb(key, encrypted_text)
    print(f"Decrypted Text: {decrypted_text}")
