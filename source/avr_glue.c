#include <stdint.h>
#include "avr_glue.h"

#if defined(__AVR__) && defined(LB_USE_SIMAVR_STDIO)
  // Optional path: only compiled if you define -DLB_USE_SIMAVR_STDIO and have headers installed
  #include <avr/io.h>
  #include <simavr/avr/avr_stdio.h>
  #include <stdio.h>

  static int simavr_putchar(char c, FILE *stream) {
      avr_stdio_putchar(c);
      return 0;
  }
  static FILE simavr_stdout = FDEV_SETUP_STREAM(simavr_putchar, NULL, _FDEV_SETUP_WRITE);

  void ensure_stdio(void) {
      static uint8_t inited = 0;
      if (!inited) {
          stdout = &simavr_stdout;
          inited = 1;
      }
  }
#else
  // Default: do nothing; FELICS runner doesn’t require printf to work
  void ensure_stdio(void) {}
#endif
