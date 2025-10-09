# Makefile for the FELICS AVR project

# ===== Toolchain / target (override from CLI if you want) =====
CC          ?= avr-gcc
MCU         ?= atmega128
TARGET_DIR  ?= ./../build
TARGET_NAME ?= felics_check
TARGET       = $(TARGET_DIR)/$(TARGET_NAME).elf

# ===== Build-time knobs (override: make SCENARIO=2 DEBUG=7 TRACE=1 PAD_EXACT=1) =====
SCENARIO ?= 0
DEBUG    ?= 7
TRACE    ?= 0          # 1 -> -DLB_TRACE
ROM_RAM  ?= 1          # 1 -> -DLB_ROM_FORCE_RAM (read constants from RAM)
PAD_EXACT   ?= 1       # 1 -> -DLB_PAD_EXACT_MULTIPLE_MSG
PAD_EMPTY_AD?= 0       # 1 -> -DLB_PAD_EMPTY_AD
PAD_EMPTY_MSG?=0       # 1 -> -DLB_PAD_EMPTY_MSG

# Extra flags from outside (OPTS="..."), will be appended to CFLAGS/LDFLAGS
OPTS      ?=
OPTS_C    ?=
OPTS_LD   ?=

# ===== Sources =====
SRCS =  ./../source/avr_glue.c \
        ./../source/crypto_aead.c \
        ./../source/test_vectors.c \
        ../../../common/felics/main_check.c \
        ../../../common/felics/common.c

# Map sources to objects into build dir
OBJS = $(patsubst ./../source/%.c,$(TARGET_DIR)/%.o,$(filter ./../source/%.c,$(SRCS)))
OBJS += $(patsubst ../../../common/felics/%.c,$(TARGET_DIR)/felics_%.o,$(filter ../../../common/felics/%.c,$(SRCS)))

# ===== Includes =====
INCLUDES = -I./../source -I./../../../common -I/opt/felics/simavr/include/simavr/avr

# ===== Defines =====
DEFINES  = -DAVR -DDEBUG=$(DEBUG) -DSCENARIO=$(SCENARIO)
ifeq ($(TRACE),1)
  DEFINES += -DLB_TRACE
endif
ifeq ($(ROM_RAM),1)
  DEFINES += -DLB_ROM_FORCE_RAM
endif
ifeq ($(PAD_EXACT),1)
  DEFINES += -DLB_PAD_EXACT_MULTIPLE_MSG
endif
ifeq ($(PAD_EMPTY_AD),1)
  DEFINES += -DLB_PAD_EMPTY_AD
endif
ifeq ($(PAD_EMPTY_MSG),1)
  DEFINES += -DLB_PAD_EMPTY_MSG
endif

# ===== C/LD flags =====
CFLAGS = -std=c99 -mmcu=$(MCU) -g \
         -fdata-sections -ffunction-sections \
         -Wcast-align -Wsign-compare -Waggregate-return -Wunused -Wfatal-errors \
         -Os -funsigned-char -fno-strict-aliasing -flto \
         $(DEFINES) $(INCLUDES) $(OPTS) $(OPTS_C)

# IMPORTANT: put objects BEFORE libraries; libraries go in LDLIBS (after objs)
LDFLAGS = -mmcu=$(MCU) -Wl,--gc-sections -Wl,--relax \
          -Wl,--undefined=_mmcu,--section-start=.mmcu=0x910000 \
          $(OPTS) $(OPTS_LD)
LDLIBS  = -Wl,-u,vfprintf -lprintf_min

# ===== Default =====
all: $(TARGET)

# ===== Link =====
$(TARGET): $(OBJS)
	@echo "Linking $@"
	@mkdir -p $(TARGET_DIR)
	$(CC) $(LDFLAGS) $^ -o $@ $(LDLIBS)
	@echo "Build complete -> $(TARGET)"

# ===== Compile rules =====
$(TARGET_DIR)/%.o: ./../source/%.c
	@echo "Compiling $<"
	@mkdir -p $(TARGET_DIR)
	$(CC) -c $(CFLAGS) $< -o $@

$(TARGET_DIR)/felics_%.o: ../../../common/felics/%.c
	@echo "Compiling $<"
	@mkdir -p $(TARGET_DIR)
	$(CC) -c $(CFLAGS) $< -o $@

# ===== Run under AVR simulator if available =====
# Usage: make run   (optionally RUN_ARGS="-m atmega128 -f 8000000")
RUN_ARGS ?= -m $(MCU) -f 8000000
run: $(TARGET)
	@if command -v run_avr >/dev/null; then \
	  echo "Running with run_avr"; \
	  run_avr $(RUN_ARGS) $(TARGET); \
	elif command -v simavr >/dev/null; then \
	  echo "Running with simavr"; \
	  simavr $(RUN_ARGS) $(TARGET); \
	else \
	  echo "No AVR simulator (run_avr/simavr) found."; \
	  exit 1; \
	fi

# ===== Convenience: build 4 FELICS scenarios with the same flags =====
scenarios:
	@for s in 0 1 2 3; do \
	  $(MAKE) --no-print-directory clean all SCENARIO=$$s || exit 1; \
	  $(MAKE) --no-print-directory run SCENARIO=$$s || true; \
	done

# ===== Clean =====
clean:
	@echo "Cleaning build directory..."
	@rm -f $(TARGET_DIR)/*.o $(TARGET)
	@echo "Clean complete."

.PHONY: all clean run scenarios
