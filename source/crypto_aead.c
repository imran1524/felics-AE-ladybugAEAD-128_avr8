// crypto_aead.c — Ladybug AEAD (FELICS-AE, AVR-safe)
// Portability: AVR constants in PROGMEM via pgm_read_*; compile with
// -DLB_ROM_FORCE_RAM to keep in RAM (direct reads).

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "api.h"
#include "avr_glue.h"
#include "../../../common/crypto_aead.h"  /* FELICS' canonical prototypes */

/* -------------------------------------------------------------------------- */
/* External debug printer (strong in FELICS common.c; weak fallback below)    */
/* -------------------------------------------------------------------------- */
void DisplayVerifyData(const unsigned char *data, unsigned int size, const char *name);

/* -------------------------------------------------------------------------- */
/* FELICS sizes — must be known before any code uses CRYPTO_* macros          */
/* -------------------------------------------------------------------------- */
#ifndef CRYPTO_KEYBYTES
#define CRYPTO_KEYBYTES 16
#endif
#ifndef CRYPTO_NSECBYTES
#define CRYPTO_NSECBYTES 0
#endif
#ifndef CRYPTO_NPUBBYTES
#define CRYPTO_NPUBBYTES 16
#endif
#ifndef CRYPTO_ABYTES
#define CRYPTO_ABYTES 16
#endif

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(CRYPTO_KEYBYTES  == 16, "Ladybug-128: key must be 16 bytes");
_Static_assert(CRYPTO_NPUBBYTES == 16, "Ladybug-128: nonce must be 16 bytes");
_Static_assert(CRYPTO_ABYTES    == 16, "Ladybug-128: tag must be 16 bytes");
#endif

/* -------------------------------------------------------------------------- */
/* Debug helpers                                                              */
/* -------------------------------------------------------------------------- */
#if defined(LB_TRACE)
  #include <stdio.h>
  #if defined(__AVR__)
    #include <avr/pgmspace.h>
    #define LB_TPRINTF(fmt, ...) do { printf_P(PSTR(fmt), ##__VA_ARGS__); } while (0)
  #else
    #define LB_TPRINTF(fmt, ...) do { printf((fmt), ##__VA_ARGS__); } while (0)
  #endif
#else
  #define LB_TPRINTF(...) do {} while (0)
#endif

#if defined(DEBUG) && (DEBUG >= 7)
static inline void dump_ct_tag(const uint8_t *c, size_t mlen, const char *label){
  DisplayVerifyData(c, mlen, label);                 /* ciphertext part */
  DisplayVerifyData(c + mlen, CRYPTO_ABYTES, "TAG"); /* tag part        */
}
#endif

/* -------------------------------------------------------------------------- */
/* Weak fallbacks for FELICS harness labels & printer                         */
/* -------------------------------------------------------------------------- */
__attribute__((weak)) const char *PLAINTEXT_NAME  = "Plaintext";
__attribute__((weak)) const char *KEY_NAME        = "Key";
__attribute__((weak)) const char *ASSOCIATED_NAME = "AssociatedData";
__attribute__((weak)) const char *CIPHERTEXT_NAME = "Ciphertext";
__attribute__((weak)) const char *TAG_NAME        = "Tag";

__attribute__((weak))
void DisplayVerifyData(const unsigned char *data, unsigned int size, const char *name) {
  (void)data; (void)size; (void)name; /* no-op on AVR; FELICS runner is headless */
}

/* -------------------------------------------------------------------------- */
/* AVR no-inline helper to avoid short-jump overflows in linker               */
/* -------------------------------------------------------------------------- */
#if defined(__AVR__)
#  define NOINLINE __attribute__((noinline))
#else
#  define NOINLINE
#endif

#if defined(__AVR__)
  #include <avr/io.h>
#endif

/* -------------------------------------------------------------------------- */
/* AVR ROM glue                                                               */
/* -------------------------------------------------------------------------- */
#if defined(__AVR__) && !defined(LB_ROM_FORCE_RAM)
  #include <avr/pgmspace.h>
  #define LB_ROM PROGMEM
  static inline uint8_t  lb_read8_P (const uint8_t  *p){ return pgm_read_byte(p); }
  static inline uint16_t lb_read16_P(const uint16_t *p){ return pgm_read_word(p); }
  static inline uint32_t lb_read32_P(const uint32_t *p){ return pgm_read_dword(p); }
  static inline uint64_t lb_read64_P(const uint64_t *p){
    const uint32_t *pp = (const uint32_t*)p;
    uint32_t lo = pgm_read_dword(&pp[0]);
    uint32_t hi = pgm_read_dword(&pp[1]);
    return ((uint64_t)hi << 32) | lo;
  }
#else
  #define LB_ROM
  static inline uint8_t  lb_read8_P (const uint8_t  *p){ return *p; }
  static inline uint16_t lb_read16_P(const uint16_t *p){ return *p; }
  static inline uint32_t lb_read32_P(const uint32_t *p){ return *p; }
  static inline uint64_t lb_read64_P(const uint64_t *p){ return *p; }
#endif

/* -------------------------------------------------------------------------- */
/* Ladybug parameters                                                         */
/* -------------------------------------------------------------------------- */
#define BLOCK_SIZE 8
#define LADYBUG_AEAD_RATE 8
#define BLOCK_NUMBER 5
#define PERMUTATION_ROUND_NUMBER 8

#define MERSENNE_EXPONENT 7
#define Mp ((1u << MERSENNE_EXPONENT) - 1)  /* 127 */

#define DOMAIN_INIT  0x01
#define DOMAIN_AD    0x02
#define DOMAIN_MSG   0x04
#define DOMAIN_FINAL 0x08

/* 5-bit S-box (table form) */
static const uint8_t LB_SBOX[32] LB_ROM = {
  28,25,0,10,20,22,21,6,23,8,26,17,29,24,19,27,9,3,15,18,1,31,2,11,12,4,30,5,16,7,13,14
};

/* Linear transform matrix (bytes × bytes, mod 2^7-1) */
static const uint8_t NMNT[8][8] LB_ROM = {
    {1,1,1,1,1,1,1,1},
    {1,111,1,0,126,16,126,0},
    {1,1,126,126,1,1,126,126},
    {1,0,126,111,126,0,1,16},
    {1,126,1,126,1,126,1,126},
    {1,16,1,0,126,111,126,0},
    {1,126,126,1,1,126,126,1},
    {1,0,126,16,126,0,1,111}
};

/* 64-bit round constants */
static const uint64_t ROUND_CONSTANTS[16] LB_ROM = {
  0x9E3779B97F4A7C15ULL, 0x243F6A8885A308D3ULL, 0xB7E151628AED2A6AULL, 0x6A09E667F3BCC908ULL,
  0xFB3A375E1013C2E1ULL, 0x71523EA340A9B9B5ULL, 0xD3E6B1F8D6C9172AULL, 0x8F24A3642E5C3B97ULL,
  0xE45C2674BE6A73F1ULL, 0xA9B8475612C3D9E0ULL, 0x7F91C4D5E2B38A06ULL, 0xC67B5A3D924F8E01ULL,
  0x93A7D6B8C529E4F0ULL, 0x5B4F7A6E1C8D3902ULL, 0x1F73E2B59A84C6D0ULL, 0x8E4D726C3B5A9F10ULL
};

/* -------------------------------------------------------------------------- */
/* Internal state and helpers                                                 */
/* -------------------------------------------------------------------------- */
typedef struct { uint64_t x[BLOCK_NUMBER]; } State;

/* pack/unpack (BE default; define LB_PACK_LE for little-endian packing) */
static inline uint64_t load_bytes(const uint8_t *data, size_t length){
  uint64_t v = 0;
#ifdef LB_PACK_LE
  for (size_t i = 0; i < length; i++) v |= ((uint64_t)data[i]) << (8*i);
#else
  for (size_t i = 0; i < length; i++) v = (v << 8) | (uint64_t)data[i];
#endif
  return v;
}
static inline void store_bytes(uint64_t v, uint8_t *out, size_t length){
#ifdef LB_PACK_LE
  for (size_t i = 0; i < length; i++){ out[i] = (uint8_t)(v & 0xFFu); v >>= 8; }
#else
  for (size_t i = 0; i < length; i++){ out[length-1-i] = (uint8_t)(v & 0xFFu); v >>= 8; }
#endif
}

/* trace helpers (state tap on x0) */
static inline void trace_x0(const char *tag, const State *st){
#if defined(LB_TRACE)
  uint8_t b[8]; store_bytes(st->x[0], b, 8);
  LB_TPRINTF("%s x0 =", tag);
  for (int i = 0; i < 8; i++) LB_TPRINTF(" %02x", b[i]);
  LB_TPRINTF("\n");
#else
  (void)tag; (void)st;
#endif
}

/* linear layer (full 8x8 accumulation mod 127) */
static NOINLINE void linear_transform(State* st, const uint8_t A[8][8]){
  for(int b=0; b<BLOCK_NUMBER; b++){
    uint8_t  bytes[BLOCK_SIZE];
    uint64_t sums [BLOCK_SIZE] = {0};

    uint64_t v = st->x[b];
#ifdef LB_PACK_LE
    for(int i=0;i<BLOCK_SIZE;i++) bytes[i] = (uint8_t)((v >> (8*i)) & 0xFFu);
#else
    for(int i=0;i<BLOCK_SIZE;i++) bytes[i] = (uint8_t)((v >> (8*(BLOCK_SIZE-1-i))) & 0xFFu);
#endif

    for(int j = 0; j < BLOCK_SIZE; j++){
      uint64_t acc = 0;
      for(int i = 0; i < BLOCK_SIZE; i++){
        acc += (uint64_t)bytes[i] * (uint64_t)lb_read8_P(&A[i][j]);
      }
      sums[j] = acc % Mp; /* Mp == 127 */
    }

#ifdef LB_PACK_LE
    v = 0; for(int i=0;i<BLOCK_SIZE;i++) v |= ((uint64_t)(sums[i] & 0xFFu) << (8*i));
#else
    v = 0; for(int i=0;i<BLOCK_SIZE;i++) v |= ((uint64_t)(sums[i] & 0xFFu) << (8*(BLOCK_SIZE-1-i)));
#endif
    st->x[b] = v;
  }
}

/* ===== Bit-plane wiring ===== */
#ifdef LB_BITS_LSB
  #define PLANE_BITPOS(i)  (i)
#else
  #define PLANE_BITPOS(i)  (63 - (i))
#endif
#ifdef LB_LANES_REVERSED
  #define LANE_POS(j)  (4 - (j))
#else
  #define LANE_POS(j)  (j)
#endif

/* permutation core */
static NOINLINE void ladybug_permutation_core(State* st, int r){
  trace_x0("[core pre-RC]", st);

  uint64_t rc = lb_read64_P(&ROUND_CONSTANTS[r]);
#if defined(LB_TRACE)
  { uint8_t rcb[8]; store_bytes(rc, rcb, 8);
    LB_TPRINTF("[rc ] ="); for (int i=0;i<8;i++) LB_TPRINTF(" %02x", rcb[i]); LB_TPRINTF("\n"); }
#endif
  st->x[0] ^= rc;
  trace_x0("[core post-RC]", st);

  uint32_t planes[64];

  /* bundle 5 lanes -> 5-bit value per plane */
  for(int i=0;i<64;i++){
    uint32_t acc = 0;
    for(int j=0;j<BLOCK_NUMBER;j++){
      acc |= (uint32_t)(((st->x[j] >> PLANE_BITPOS(i)) & 1ULL) << LANE_POS(j));
    }
    planes[i] = acc & 0x1Fu;
  }

  /* S-box per plane */
  for(int i=0;i<64;i++){
#if defined(__AVR__) && !defined(LB_ROM_FORCE_RAM)
    uint8_t idx = (uint8_t)planes[i];
    planes[i] = lb_read8_P(&LB_SBOX[idx]);
#else
    planes[i] = LB_SBOX[(uint8_t)planes[i]];
#endif
  }

  /* unbundle back */
  memset(st->x, 0, sizeof(st->x));
  for(int i=0;i<64;i++){
    uint32_t v = planes[i];
    for(int j=0;j<BLOCK_NUMBER;j++){
      if(v & (1u << LANE_POS(j))) st->x[j] |= (1ULL << PLANE_BITPOS(i));
    }
  }

  linear_transform(st, NMNT);
}

static NOINLINE void ladybug_permutation(State* st, int rounds){
  for(int r=0;r<rounds;r++) ladybug_permutation_core(st, r);
}

/* Domain separation */
static inline void apply_domain(State* st, int rounds, uint8_t domain){
  st->x[1] ^= domain;
  ladybug_permutation(st, rounds);
}

/* init */
static inline void ladybug_initialize(State* st, const uint8_t* k, const uint8_t* n, int rounds){
  memset(st->x, 0, sizeof(st->x));
  st->x[0] = ((uint64_t)(CRYPTO_KEYBYTES*8)   << 56)
           | ((uint64_t)(LADYBUG_AEAD_RATE*8) << 48)
           | ((uint64_t)7                     << 40)
           | ((uint64_t)8                     << 32);
  st->x[1] = load_bytes(k,      8);
  st->x[2] = load_bytes(k + 8,  8);
  st->x[3] = load_bytes(n,      8);
  st->x[4] = load_bytes(n + 8,  8);

  apply_domain(st, rounds, DOMAIN_INIT);
  trace_x0("[init]", st);
}

/* AD */
static inline void ladybug_process_ad(State* st, const uint8_t* ad, size_t adlen){
  const size_t rate = LADYBUG_AEAD_RATE;

  if (!ad || adlen == 0) {
#ifdef LB_PAD_EMPTY_AD
    uint8_t last[LADYBUG_AEAD_RATE] = {0};
    last[0] = 0x80;
    st->x[0] ^= load_bytes(last, rate);
    ladybug_permutation(st, PERMUTATION_ROUND_NUMBER);
    LB_TPRINTF("[ladybug] AD: absorbed empty-AD padding block.\n");
#endif
    apply_domain(st, PERMUTATION_ROUND_NUMBER, DOMAIN_AD);
    trace_x0("[after AD(empty)]", st);
    return;
  }

  size_t i = 0;
  for (; i + rate <= adlen; i += rate) {
    uint64_t blk = load_bytes(ad + i, rate);
    st->x[0] ^= blk;
    ladybug_permutation(st, PERMUTATION_ROUND_NUMBER);
  }

  size_t rem = adlen - i;
  if (rem) {
    uint8_t last[LADYBUG_AEAD_RATE] = {0};
    memcpy(last, ad + i, rem);
    last[rem] = 0x80;
    st->x[0] ^= load_bytes(last, rate);
    ladybug_permutation(st, PERMUTATION_ROUND_NUMBER);
  }
  apply_domain(st, PERMUTATION_ROUND_NUMBER, DOMAIN_AD);
  trace_x0("[after AD]", st);
}

/* encrypt */
static inline void ladybug_encrypt_core(State* st, int rounds,
                                        const uint8_t* m, size_t mlen,
                                        uint8_t* c)
{
  const size_t rate = LADYBUG_AEAD_RATE;
  const size_t full = (mlen / rate);
  const size_t rem  = (mlen % rate);

  LB_TPRINTF("[ladybug] msg: mlen=%u rate=8 full=%u rem=%u.\n",
             (unsigned)mlen, (unsigned)full, (unsigned)rem);

  /* full blocks */
  for (size_t i = 0; i < full; i++) {
    uint64_t blk = load_bytes(m + i * rate, rate);
    st->x[0] ^= blk;
    store_bytes(st->x[0], c + i * rate, rate);
    ladybug_permutation(st, rounds);
  }

  /* tail */
  if (rem) {
    uint8_t last[LADYBUG_AEAD_RATE] = {0};
    memcpy(last, m + full * rate, rem);
    last[rem] = 0x80;
    st->x[0] ^= load_bytes(last, rate);

    uint8_t ks[LADYBUG_AEAD_RATE];
    store_bytes(st->x[0], ks, rate);
    memcpy(c + full * rate, ks, rem);

    ladybug_permutation(st, rounds);
  }
#if defined(LB_PAD_EMPTY_MSG)
  else if (mlen == 0) {
    uint8_t last[LADYBUG_AEAD_RATE] = {0};
    last[0] = 0x80;
    st->x[0] ^= load_bytes(last, rate);
    ladybug_permutation(st, rounds);
    LB_TPRINTF("[ladybug] msg: absorbed empty-msg padding block.\n");
  }
#endif
#if defined(LB_PAD_EXACT_MULTIPLE_MSG)
  else if (mlen > 0) {
    /* EXACT-MULTIPLE padding: absorb one padded block but emit no ciphertext */
    uint8_t last[LADYBUG_AEAD_RATE] = {0};
    last[0] = 0x80;
    st->x[0] ^= load_bytes(last, rate);
    ladybug_permutation(st, rounds);
    LB_TPRINTF("[ladybug] msg: absorbed exact-multiple padding block.\n");
  }
#endif

  apply_domain(st, rounds, DOMAIN_MSG);
}

/* decrypt */
static inline void ladybug_decrypt_core(State* st, int rounds,
                                        const uint8_t* c, size_t clen,
                                        uint8_t* m)
{
  const size_t rate = LADYBUG_AEAD_RATE;
  const size_t full = (clen / rate);
  const size_t rem  = (clen % rate);

  LB_TPRINTF("[ladybug] dec: clen=%u rate=8 full=%u rem=%u.\n",
             (unsigned)clen, (unsigned)full, (unsigned)rem);

  /* full blocks */
  for (size_t i = 0; i < full; i++) {
    uint64_t cblk = load_bytes(c + i * rate, rate);
    uint64_t mblk = st->x[0] ^ cblk;
    store_bytes(mblk, m + i * rate, rate);
    st->x[0] ^= mblk; /* == cblk */
    ladybug_permutation(st, rounds);
  }

  /* tail */
  if (rem) {
    uint8_t in[LADYBUG_AEAD_RATE] = {0};
    memcpy(in, c + full * rate, rem);
    uint64_t cpart = load_bytes(in, rate);

    uint64_t mpart = st->x[0] ^ cpart;
    uint8_t  mfull[LADYBUG_AEAD_RATE];
    store_bytes(mpart, mfull, rate);
    memcpy(m + full * rate, mfull, rem);

    uint8_t pad[LADYBUG_AEAD_RATE] = {0};
    memcpy(pad, m + full * rate, rem);
    pad[rem] = 0x80;
    st->x[0] ^= load_bytes(pad, rate);
    ladybug_permutation(st, rounds);
  }
#if defined(LB_PAD_EMPTY_MSG)
  else if (clen == 0) {
    uint8_t pad[LADYBUG_AEAD_RATE] = {0};
    pad[0] = 0x80;
    st->x[0] ^= load_bytes(pad, rate);
    ladybug_permutation(st, rounds);
    LB_TPRINTF("[ladybug] dec: absorbed empty-msg padding block.\n");
  }
#endif
#if defined(LB_PAD_EXACT_MULTIPLE_MSG)
  else if (clen > 0) {
    /* Mirror EXACT-MULTIPLE padding */
    uint8_t pad[LADYBUG_AEAD_RATE] = {0};
    pad[0] = 0x80;
    st->x[0] ^= load_bytes(pad, rate);
    ladybug_permutation(st, rounds);
    LB_TPRINTF("[ladybug] dec: absorbed exact-multiple padding block.\n");
  }
#endif

  apply_domain(st, rounds, DOMAIN_MSG);
}

/* finalize */
static inline void ladybug_finalize(State *st, const uint8_t *key, uint8_t *tag, int rounds){
  uint64_t K0 = load_bytes(key,     8);
  uint64_t K1 = load_bytes(key + 8, 8);

  st->x[1] ^= K0;
  st->x[2] ^= K1;
  ladybug_permutation(st, rounds);

  st->x[3] ^= K0;
  st->x[4] ^= K1;

  store_bytes(st->x[3], tag,     8);
  store_bytes(st->x[4], tag + 8, 8);

#if defined(LB_TRACE)
  LB_TPRINTF("[ladybug] tag(computed)=");
  for (int i=0;i<16;i++) LB_TPRINTF(" %02x", tag[i]);
  LB_TPRINTF(".\n");
#endif
  K0 = K1 = 0;
}

/* -------------------------------------------------------------------------- */
/* FELICS-AE API (matches ../../../common/crypto_aead.h exactly)              */
/* -------------------------------------------------------------------------- */
int crypto_aead_encrypt(
    uint8_t *c, size_t *clen,
    const uint8_t *m, size_t mlen,
    const uint8_t *ad, size_t adlen,
    const uint8_t *npub,
    const uint8_t *k
){
#if defined(__AVR__) && defined(LB_TRACE)
  ensure_stdio();
#endif
  LB_TPRINTF("[ladybug] ENC SCENARIO=%d mlen=%u adlen=%u.\n",
             (int)SCENARIO, (unsigned)mlen, (unsigned)adlen);

  if (!c || !clen || !k || !npub || (!m && mlen) || (!ad && adlen))
    return -1;

  State st;
  ladybug_initialize(&st, k, npub, PERMUTATION_ROUND_NUMBER);
  ladybug_process_ad(&st, ad, adlen);

  if (mlen)
    ladybug_encrypt_core(&st, PERMUTATION_ROUND_NUMBER, m, mlen, c);
  else
    ladybug_encrypt_core(&st, PERMUTATION_ROUND_NUMBER, NULL, 0, c);

  trace_x0("[before finalize]", &st);
  ladybug_finalize(&st, k, c + mlen, PERMUTATION_ROUND_NUMBER);

  *clen = mlen + CRYPTO_ABYTES;
  memset(&st, 0, sizeof(st));

#if defined(DEBUG) && (DEBUG >= 7)
  dump_ct_tag(c, mlen, "CT");
  {
    uint8_t lens[2] = { (uint8_t)mlen, (uint8_t)adlen };
    DisplayVerifyData(lens, 2, "LEN(m,ad)");
  }
#endif
  return 0;
}

int crypto_aead_decrypt(
    uint8_t *m, size_t *mlen,
    const uint8_t *c, size_t clen,
    const uint8_t *ad, size_t adlen,
    const uint8_t *npub,
    const uint8_t *k
){
#if defined(__AVR__) && defined(LB_TRACE)
  ensure_stdio();
#endif
  LB_TPRINTF("[ladybug] DEC SCENARIO=%d clen=%u adlen=%u.\n",
             (int)SCENARIO, (unsigned)clen, (unsigned)adlen);

  if (!m || !mlen || !k || !npub || !c) return -1;
  if (clen < CRYPTO_ABYTES) return -1;

  const size_t ct_len = clen - CRYPTO_ABYTES;
  const uint8_t *tag_in = c + ct_len;

  State st;
  ladybug_initialize(&st, k, npub, PERMUTATION_ROUND_NUMBER);
  ladybug_process_ad(&st, ad, adlen);

  if (ct_len)
    ladybug_decrypt_core(&st, PERMUTATION_ROUND_NUMBER, c, ct_len, m);
  else
    ladybug_decrypt_core(&st, PERMUTATION_ROUND_NUMBER, NULL, 0, m);

  uint8_t tag[CRYPTO_ABYTES];
  trace_x0("[before finalize]", &st);
  ladybug_finalize(&st, k, tag, PERMUTATION_ROUND_NUMBER);

#if defined(DEBUG) && (DEBUG >= 7)
  dump_ct_tag(c, ct_len, "CT(dec)");
  {
    uint8_t lens[2] = { (uint8_t)ct_len, (uint8_t)adlen };
    DisplayVerifyData(lens, 2, "LEN(m,ad)");
  }
#endif

  unsigned int diff = 0;
  for (size_t i = 0; i < CRYPTO_ABYTES; i++)
    diff |= (unsigned int)(tag[i] ^ tag_in[i]);

  memset(&st, 0, sizeof(st));
  memset(tag, 0, sizeof(tag));

  if (diff != 0) {
    if (ct_len) memset(m, 0, ct_len);
    return -1;
  }

  *mlen = ct_len;

#if defined(DEBUG) && (DEBUG >= 7)
  {
    uint8_t lens[2] = { (uint8_t)ct_len, (uint8_t)adlen };
    DisplayVerifyData(lens, 2, "LEN(m,ad)");
  }
#endif
  return 0;
}
