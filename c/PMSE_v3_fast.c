/////////////////////////////////////////////////////////////////
// Pretty Modular Symetric Encryption (PMSE)
// PMSEv3.1 fast encryption version - revision 12/2026
// This code has been developed by Etienne LEMAIRE
// Published here: https://doi.org/10.48550/arXiv.1905.08150
// Web demo of PMSE :  http://blocksnet.free.fr/PMSE/
// Voir PMSE_v3_fast.h pour la liste des corrections.
/////////////////////////////////////////////////////////////////

#include "PMSE_v3_fast.h"

typedef struct {
    uint32_t Yn, n, K;   /* K : état persistant (IV + sel), jamais oublié */
    uint8_t  x1, x2, xt, xd;
    const uint8_t *pass, *pass2;
    size_t l_pass, l_pass2;
} pmse_state;

/* Bloc 1 : un octet pseudo-aléatoire. Met aussi à jour xd (choix de permutation). */
static uint8_t pmse_next(pmse_state *s)
{
    uint32_t i = s->n++;
    uint8_t x0, x3;

    s->Yn = (uint32_t)s->x2 * i * i + (uint32_t)s->x1 * i + (s->Yn >> (s->x1 & 0x07)) + s->K;
    s->xd = (uint8_t)s->Yn;
    x0 = (uint8_t)((s->Yn >> 24) ^ (s->Yn >> 16) ^ (s->Yn >> 8) ^ s->Yn);

    s->x1 = s->pass[i % s->l_pass];
    s->x2 = s->pass2[(i + s->x1) % s->l_pass2];
    x3 = (uint8_t)((s->Yn >> 3) + ((uint32_t)s->xt << 1));
    s->xt = x0 ^ s->x1 ^ s->x2 ^ x3;
    s->K = (uint32_t)((s->K ^ s->xt) * 0x01000193UL);  /* multiplication bijective : K ne converge pas */
    return s->xt;
}

static void pmse_init(pmse_state *s,
                      const uint8_t *pass, size_t l_pass,
                      const uint8_t *pass2, size_t l_pass2,
                      const uint8_t iv[PMSE_IV_LEN],
                      const uint8_t *salt, size_t l_salt)
{
    size_t k;
    s->pass = pass;   s->l_pass = l_pass;
    s->pass2 = pass2; s->l_pass2 = l_pass2;
    s->x1 = iv[1]; s->x2 = iv[2]; s->xt = iv[4]; s->Yn = iv[5]; s->K = 0x811C9DC5UL; s->n = 0; s->xd = 0;

    /* absorption de l'IV puis du sel (multiplication type FNV) */
    for (k = 0; k < PMSE_IV_LEN + l_salt; k++) {
        uint8_t c = (k < PMSE_IV_LEN) ? iv[k] : salt[k - PMSE_IV_LEN];
        s->K  = (uint32_t)((s->K ^ c) * 0x01000193UL);
        s->xt = (uint8_t)(s->xt + c + (uint8_t)(s->K >> 24));
    }
    for (k = 0; k < PMSE_WARMUP; k++)
        pmse_next(s);
}

/* Bloc 2 : déconstruction (rotations de bits) et inverse */
static uint8_t pmse_deconstruct(uint8_t d, uint8_t sel)
{
    switch (sel & 0x03) {
        case 0:  return (uint8_t)((d << 4) | (d >> 4));                       /* quartets */
        case 1:  return (uint8_t)((d << 2) | (d >> 6));                       /* rot. 2   */
        case 2:  return (uint8_t)(((d & 0x33) << 2) | ((d & 0xCC) >> 2));     /* paires   */
        default: return (uint8_t)((d << 3) | (d >> 5));                       /* rot. 3   */
    }
}

static uint8_t pmse_reconstruct(uint8_t d, uint8_t sel)
{
    switch (sel & 0x03) {
        case 0:  return (uint8_t)((d << 4) | (d >> 4));
        case 1:  return (uint8_t)((d >> 2) | (d << 6));
        case 2:  return (uint8_t)(((d & 0x33) << 2) | ((d & 0xCC) >> 2));
        default: return (uint8_t)((d >> 3) | (d << 5));
    }
}

void pmse_encrypt(uint8_t *msg, size_t l_msg,
                  const uint8_t *pass, size_t l_pass,
                  const uint8_t *pass2, size_t l_pass2,
                  const uint8_t iv[PMSE_IV_LEN],
                  const uint8_t *salt, size_t l_salt)
{
    pmse_state s;
    size_t i;
    if (!l_pass || !l_pass2) return;
    pmse_init(&s, pass, l_pass, pass2, l_pass2, iv, salt, l_salt);
    for (i = 0; i < l_msg; i++) {
        uint8_t xt = pmse_next(&s);
        msg[i] = pmse_deconstruct(msg[i], s.xd) ^ xt;   /* Bloc 3 : XOR */
    }
}

void pmse_decrypt(uint8_t *msg, size_t l_msg,
                  const uint8_t *pass, size_t l_pass,
                  const uint8_t *pass2, size_t l_pass2,
                  const uint8_t iv[PMSE_IV_LEN],
                  const uint8_t *salt, size_t l_salt)
{
    pmse_state s;
    size_t i;
    if (!l_pass || !l_pass2) return;
    pmse_init(&s, pass, l_pass, pass2, l_pass2, iv, salt, l_salt);
    for (i = 0; i < l_msg; i++) {
        uint8_t xt = pmse_next(&s);
        msg[i] = pmse_reconstruct(msg[i] ^ xt, s.xd);
    }
}
