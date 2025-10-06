// #define CRYPTO_KEYBYTES   16   // or your actual key size
// #define CRYPTO_NSECBYTES  0
// #define CRYPTO_NPUBBYTES  16   // nonce size
// #define CRYPTO_ABYTES     16   // tag size
#ifndef API_H
#define API_H

// Defines the sizes of the cryptographic primitives.
// These must match your implementation.
#define CRYPTO_KEYBYTES   16
#define CRYPTO_NSECBYTES  0
#define CRYPTO_NPUBBYTES  16
#define CRYPTO_ABYTES     16

// The correct 9-argument SUPERCOP prototype for the encryption function.
int crypto_aead_encrypt(
    unsigned char *c, unsigned long long *clen,
    const unsigned char *m, unsigned long long mlen,
    const unsigned char *ad, unsigned long long adlen,
    const unsigned char *nsec,
    const unsigned char *npub,
    const unsigned char *k
);

// The correct 9-argument SUPERCOP prototype for the decryption function.
int crypto_aead_decrypt(
    unsigned char *m, unsigned long long *mlen,
    unsigned char *nsec,
    const unsigned char *c, unsigned long long clen,
    const unsigned char *ad, unsigned long long adlen,
    const unsigned char *npub,
    const unsigned char *k
);

#endif // API_H