// vulnerable_aes_ecb.c
#include <openssl/aes.h>
#include <stdio.h>
#include <string.h>

void encrypt_aes_ecb(const char *key, const char *plaintext, char *ciphertext) {
    AES_KEY aes_key;
    AES_set_encrypt_key((const unsigned char *)key, 128, &aes_key);
    AES_ecb_encrypt((const unsigned char *)plaintext, (unsigned char *)ciphertext, &aes_key, AES_ENCRYPT);
}

int main() {
    const char *key = "1234567890123456";
    const char *plaintext = "Hello, World!";
    char ciphertext[16];
    encrypt_aes_ecb(key, plaintext, ciphertext);
    printf("AES-ECB Ciphertext: ");
    for (int i = 0; i < 16; i++) {
        printf("%02x", (unsigned char)ciphertext[i]);
    }
    printf("\n");
    return 0;
}