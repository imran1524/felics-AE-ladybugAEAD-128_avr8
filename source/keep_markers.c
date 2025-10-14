// ~/felics-ae/source/ciphers/ladybug-128_vavr8/source/keep_markers.c
// Strong, minimal definitions: exactly `nop; ret` each (no weak, no constructor).
__asm__(
  ".global BeginEncryption\n"
  "BeginEncryption:\n\t"
  "nop\n\t"
  "ret\n\t"

  ".global EndEncryption\n"
  "EndEncryption:\n\t"
  "nop\n\t"
  "ret\n\t"

  ".global BeginDecryption\n"
  "BeginDecryption:\n\t"
  "nop\n\t"
  "ret\n\t"

  ".global EndDecryption\n"
  "EndDecryption:\n\t"
  "nop\n\t"
  "ret\n\t"
);
