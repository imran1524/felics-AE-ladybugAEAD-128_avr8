// aead_harness.c — boundary/negative tests for Ladybug AEAD
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>

#ifndef CRYPTO_ABYTES
#define CRYPTO_ABYTES 16
#endif

/* Match your 8-arg, size_t-based API (no nsec) */
int crypto_aead_encrypt(unsigned char *c, size_t *clen,
                        const unsigned char *m, size_t mlen,
                        const unsigned char *ad, size_t adlen,
                        const unsigned char *npub,
                        const unsigned char *k);

int crypto_aead_decrypt(unsigned char *m, size_t *mlen,
                        const unsigned char *c, size_t clen,
                        const unsigned char *ad, size_t adlen,
                        const unsigned char *npub,
                        const unsigned char *k);

/* Lengths to hit edges & multi-block paths (rate=8 bytes) */
static const size_t LENS[] = {0,1,2,7,8,9,15,16,17,31,32,33,64,255};

static void fill(uint8_t *p, size_t n, uint8_t seed){
  for(size_t i=0;i<n;i++) p[i] = (uint8_t)(seed + 31*i);
}

int main(void){
  uint8_t k[16]={0}, n[16]={0}, ad[255], m[255], c[255+CRYPTO_ABYTES], m2[255];
  uint8_t c2[255+CRYPTO_ABYTES];
  size_t clen=0, clen2=0, mlen2=0;
  int fails=0, tests=0;

  for(size_t ai=0; ai<sizeof(LENS)/sizeof(LENS[0]); ++ai){
    for(size_t mi=0; mi<sizeof(LENS)/sizeof(LENS[0]); ++mi){
      size_t adlen=LENS[ai], mlen=LENS[mi];
      fill(ad, adlen, 0xA5);
      fill(m, mlen, 0x11);

      // Encrypt
      int r = crypto_aead_encrypt(c, &clen, m, mlen, ad, adlen, n, k);
      tests++;
      if(r!=0 || clen!=mlen+CRYPTO_ABYTES){
        printf("Encrypt API fail (ad=%zu, m=%zu): r=%d clen=%zu\n", adlen, mlen, r, clen);
        fails++; continue;
      }

      // Determinism: re-encrypt must match
      r = crypto_aead_encrypt(c2, &clen2, m, mlen, ad, adlen, n, k);
      if(r!=0 || clen2!=clen || memcmp(c,c2,clen)!=0){
        printf("Non-deterministic (ad=%zu, m=%zu)\n", adlen, mlen);
        fails++;
      }

      // Decrypt OK
      r = crypto_aead_decrypt(m2, &mlen2, c, clen, ad, adlen, n, k);
      if(r!=0 || mlen2!=mlen || memcmp(m,m2,mlen)!=0){
        printf("Decrypt mismatch (ad=%zu, m=%zu)\n", adlen, mlen);
        fails++;
      }

      // Negative: flip 1 bit in TAG
      c[clen-1] ^= 0x80;
      r = crypto_aead_decrypt(m2, &mlen2, c, clen, ad, adlen, n, k);
      if(r==0){
        printf("Tag forgery accepted (ad=%zu, m=%zu)\n", adlen, mlen);
        fails++;
      }
      c[clen-1] ^= 0x80;

      // Negative: flip 1 bit in ciphertext body (if any data)
      if (mlen > 0) {
        c[0] ^= 0x01;
        r = crypto_aead_decrypt(m2, &mlen2, c, clen, ad, adlen, n, k);
        if (r == 0) {
          printf("Ciphertext tamper accepted (ad=%zu, m=%zu)\n", adlen, mlen);
          fails++;
        }
        c[0] ^= 0x01;
      }

      // Negative: tamper with Associated Data
      if (adlen > 0) {
        ad[0] ^= 1;
        r = crypto_aead_decrypt(m2, &mlen2, c, clen, ad, adlen, n, k);
        if (r == 0) {
          printf("AD tamper accepted (ad=%zu, m=%zu)\n", adlen, mlen);
          fails++;
        }
        ad[0] ^= 1;  // undo tamper
      } else {
        // For adlen==0, test length/content mismatch (must fail)
        uint8_t ad1 = 0x01;
        r = crypto_aead_decrypt(m2, &mlen2, c, clen, &ad1, 1, n, k);
        if (r == 0) {
          printf("AD length/content mismatch accepted (ad=0->1, m=%zu)\n", mlen);
          fails++;
        }
      }
    }
  }

  printf("AEAD tests: %d failures out of %d cases\n", fails, tests);
  return fails ? 1 : 0;
}
