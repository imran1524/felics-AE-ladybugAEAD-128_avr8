#ifndef API_H
#define API_H
#include <stddef.h>

#define CRYPTO_KEYBYTES   16
#define CRYPTO_NSECBYTES  0
#define CRYPTO_NPUBBYTES  16
#define CRYPTO_ABYTES     16

extern const char *PLAINTEXT_NAME;
extern const char *KEY_NAME;
extern const char *ASSOCIATED_NAME;
extern const char *CIPHERTEXT_NAME;
extern const char *TAG_NAME;

#endif
