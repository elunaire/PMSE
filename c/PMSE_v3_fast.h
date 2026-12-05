/////////////////////////////////////////////////////////////////
// Pretty Modular Symetric Encryption (PMSE)
// PMSEv3.1 fast encryption version - revision 12/2026
// This code has been developed by Etienne LEMAIRE
// Published here: https://doi.org/10.48550/arXiv.1905.08150
// Web demo of PMSE :  http://blocksnet.free.fr/PMSE/
//
// v3.1 (NON compatible avec v3.0) :
//  - types de taille fixe (uint8_t / uint32_t) : plus de débordement signé
//    (comportement indéfini) ni d'index négatif, et même résultat sur AVR
//    (int 16 bits) que sur PC ;
//  - en v3.0 l'état (Yn, xt) était « oublié » en ~9 octets : au-delà, le flux
//    de clé ne dépendait que des mots de passe et de la position, plus de l'IV.
//    Ajout d'un registre persistant K (32 bits) où sont absorbés l'IV et le sel,
//    réinjecté dans Yn et mis à jour à chaque octet ; puis 64 tours à vide ;
//  - suppression de la réinitialisation sur xt==0 (clé dérivée de l'IV public,
//    et division par zéro possible si un octet de l'IV valait 0) ;
//  - l'IV a désormais une taille unique (PMSE_IV_LEN) entre .h, .c et main.c.
//
// ATTENTION : algorithme expérimental, non analysé par la communauté.
// Ne pas utiliser pour protéger des données réelles (préférer Ascon-128).
/////////////////////////////////////////////////////////////////
#ifndef PMSE_V3_FAST_H
#define PMSE_V3_FAST_H

#include <stdint.h>
#include <stddef.h>

#define PMSE_IV_LEN  6
#define PMSE_WARMUP  64

/* Chiffrement en place. pass et pass2 non vides ; IV unique par message. */
void pmse_encrypt(uint8_t *msg, size_t l_msg,
                  const uint8_t *pass, size_t l_pass,
                  const uint8_t *pass2, size_t l_pass2,
                  const uint8_t iv[PMSE_IV_LEN],
                  const uint8_t *salt, size_t l_salt);

/* Déchiffrement en place (mêmes paramètres). */
void pmse_decrypt(uint8_t *msg, size_t l_msg,
                  const uint8_t *pass, size_t l_pass,
                  const uint8_t *pass2, size_t l_pass2,
                  const uint8_t iv[PMSE_IV_LEN],
                  const uint8_t *salt, size_t l_salt);

#endif
