// ~/felics-ae/source/ciphers/ladybug-128_vavr8/source/keep_markers.c
#include <stdint.h>

/* Declared in ../../../common/felics/common.c */
extern void BeginEncryption(void);
extern void EndEncryption(void);
extern void BeginDecryption(void);
extern void EndDecryption(void);

/* Taking addresses forces the symbols to exist; 'used' keeps these refs. */
__attribute__((used)) static void * volatile k0 = (void*)BeginEncryption;
__attribute__((used)) static void * volatile k1 = (void*)EndEncryption;
__attribute__((used)) static void * volatile k2 = (void*)BeginDecryption;
__attribute__((used)) static void * volatile k3 = (void*)EndDecryption;
