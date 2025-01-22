#include <stdio.h>
#include <openssl/md5.h>
#include <string.h>

int main() {
    const char *data = "SensitiveData";
    unsigned char hash[MD5_DIGEST_LENGTH];
    MD5((unsigned char*)data, strlen(data), hash);

    printf("MD5 Hash: ");
    for(int i = 0; i < MD5_DIGEST_LENGTH; i++)
        printf("%02x", hash[i]);
    printf("\n");

    return 0;
}
