#include <openssl/aes.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>

void encrypt_aes(const unsigned char *key, const unsigned char *plaintext, unsigned char *ciphertext, unsigned char *iv) {
    AES_KEY aes_key;
    AES_set_encrypt_key(key, 128, &aes_key);
    AES_cbc_encrypt(plaintext, ciphertext, strlen((const char *)plaintext) + 1, &aes_key, iv, AES_ENCRYPT);
}

int main() {
    unsigned char key[16] = "thisisasecretkey"; // 16 bytes for AES-128
    unsigned char iv[AES_BLOCK_SIZE];
    unsigned char plaintext[] = "Hello, World!";
    unsigned char ciphertext[128];

    if (!RAND_bytes(iv, AES_BLOCK_SIZE)) {
        fprintf(stderr, "Failed to generate IV\n");
        return 1;
    }

    encrypt_aes(key, plaintext, ciphertext, iv);

    printf("AES Encrypted Ciphertext: ");
    for (size_t i = 0; i < strlen((const char *)plaintext) + 1 + AES_BLOCK_SIZE; i++) {
        printf("%02x", ciphertext[i]);
    }
    printf("\n");
    return 0;
}