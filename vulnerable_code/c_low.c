// vulnerable_blowfish.c
#include <openssl/blowfish.h>
#include <stdio.h>
#include <string.h>

void encrypt_blowfish(const char *key, const char *plaintext, char *ciphertext) {
    BF_KEY bf_key;
    BF_set_key(&bf_key, 8, (const unsigned char *)key);
    BF_ecb_encrypt((const unsigned char *)plaintext, (unsigned char *)ciphertext, &bf_key, BF_ENCRYPT);
}

int main() {
    const char *key = "12345678";
    const char *plaintext = "Hello, World!";
    char ciphertext[8];
    encrypt_blowfish(key, plaintext, ciphertext);
    printf("Blowfish Ciphertext: ");
    for (int i = 0; i < 8; i++) {
        printf("%02x", (unsigned char)ciphertext[i]);
    }
    printf("\n");
    return 0;
}