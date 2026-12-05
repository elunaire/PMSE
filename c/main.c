#include <stdio.h>
#include <string.h>
#include "PMSE_v3_fast.h"

static void hex(const char *label, const uint8_t *b, size_t n)
{
    size_t i;
    printf("%s", label);
    for (i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

int main(void)
{
    char texte[] = "Bonjour, je teste PMSE, pretty modular symetric encryption, ceci est simplement un test! Encore un!";
    const char pass_1[] = "zc2dhvnepc#b91";
    const char pass_2[] = "coucou21";
    const uint8_t iv_[PMSE_IV_LEN] = { '1', 'q', '2', '3', 'd', 'f' };
    const char salt_[] = "fHjKll";
    size_t n = strlen(texte);

    printf("Texte      : %s\n", texte);
    pmse_encrypt((uint8_t *)texte, n, (const uint8_t *)pass_1, strlen(pass_1),
                 (const uint8_t *)pass_2, strlen(pass_2), iv_,
                 (const uint8_t *)salt_, strlen(salt_));
    hex("Chiffre    : ", (const uint8_t *)texte, n);   /* binaire : affiché en hexa */
    pmse_decrypt((uint8_t *)texte, n, (const uint8_t *)pass_1, strlen(pass_1),
                 (const uint8_t *)pass_2, strlen(pass_2), iv_,
                 (const uint8_t *)salt_, strlen(salt_));
    printf("Dechiffre  : %s\n", texte);
    return 0;
}
