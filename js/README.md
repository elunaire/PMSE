# PMSE
Pretty Modular Symetric Encryption (PMSE)

> ⚠️ **Experimental project — do not use to protect real data.**
> PMSE is a personal research / educational cipher. It has not been analysed by the
> cryptographic community and provides **no integrity or authenticity** (the checksum
> is not a MAC). Its statistical properties (entropy close to a One-Time-Pad on
> images) do not prove it is secure.
>
> **For any real deployment, use [Ascon-128](https://csrc.nist.gov/pubs/sp/800/232/final)**
> (standardised by NIST as Ascon-AEAD128 in SP 800-232), an authenticated cipher
> designed for constrained devices, including 8-bit microcontrollers.
> Reference implementations: https://github.com/ascon/ascon-c

Web demo of PMSE:  http://blocksnet.free.fr/PMSE/

Web PMSE file encrypter: http://blocksnet.free.fr/PMSE/pmse_file_encrypter/

Web demo of PULS (PRNG of PMSE): http://blocksnet.free.fr/PRNG/

Preprint: https://doi.org/10.48550/arXiv.1905.08150

Fast C version:  https://github.com/elunaire/PMSE/tree/C-version


PMSE (Pretty Modular Symetric Encryption) use 1 or 2 passwords in order to create a pseudo-random key as long as the message to be encrypted, including data deconstruction and reconstruction. Encryption method tested with image encryption tends to the entropy obtained with One-Time-Pad encryption (cf. https://doi.org/10.48550/arXiv.1905.08150 ). The C version (cf. C-branch) is pretty fast and fits 8-bit microcontrollers, for experimentation only (see warning above).

## Changes in v3.1 (12/2026) — not compatible with previous versions

- The generator state was "forgotten" after ~9 bytes: beyond that, the keystream
  depended only on the passwords and the byte position, not on the IV. A persistent
  32-bit register now absorbs the IV and the salt and is updated at each byte.
- The salt is now actually used (it was only written in the header).
- Removed the reset on `xt == 0`, which encrypted some bytes with a value derived
  from the public IV.
- JS: fixed operator-precedence bugs (partial bitwise NOT was never applied,
  wrong `b_cst` range) and the checksum mismatch between encryption and decryption.
- C: fixed-size types (`uint8_t`, `uint32_t`), no signed overflow, same results on
  AVR (16-bit `int`) and PC; consistent IV size; salt added to the API.
