#include <openssl/des.h>
#include <string.h>
#include <stdio.h>

void des_encrypt_decrypt(const char *plaintext) {
    DES_cblock key = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF}; // 56-bit key
    DES_key_schedule schedule;
    DES_set_key(&key, &schedule);

    DES_cblock iv = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    DES_cblock ciphertext, decrypted;

    // Encrypt
    DES_ncbc_encrypt((unsigned char *)plaintext, ciphertext, strlen(plaintext) + 1, &schedule, &iv, DES_ENCRYPT);

    // Decrypt
    DES_ncbc_encrypt(ciphertext, decrypted, sizeof(ciphertext), &schedule, &iv, DES_DECRYPT);
    printf("Decrypted: %s\n", decrypted);
}

int main() {
    des_encrypt_decrypt("Hello, DES!");
    return 0;
}