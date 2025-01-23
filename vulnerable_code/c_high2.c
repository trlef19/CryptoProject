// vulnerable_des.c
#include <openssl/des.h>
#include <stdio.h>
#include <string.h>

void encrypt_des(const char *key, const char *plaintext, char *ciphertext) {
    DES_cblock key_enc;
    DES_key_schedule schedule;
    memcpy(key_enc, key, 8);
    DES_set_key_unchecked(&key_enc, &schedule);
    DES_ecb_encrypt((const_DES_cblock *)plaintext, (DES_cblock *)ciphertext, &schedule, DES_ENCRYPT);
}

int main() {
    const char *key = "12345678";
    const char *plaintext = "Hello, World!";
    char ciphertext[8];
    encrypt_des(key, plaintext, ciphertext);
    printf("DES Ciphertext: ");
    for (int i = 0; i < 8; i++) {
        printf("%02x", (unsigned char)ciphertext[i]);
    }
    printf("\n");
    return 0;
}