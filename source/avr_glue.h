#ifndef AVR_GLUE_H
#define AVR_GLUE_H

#if defined(__AVR__)
void ensure_stdio(void);
#else
static inline void ensure_stdio(void) {}
#endif

#endif // AVR_GLUE_H
