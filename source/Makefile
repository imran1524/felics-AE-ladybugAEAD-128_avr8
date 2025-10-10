# Top-level Makefile for ladybug-128 AVR8 experiments

SHELL := /bin/bash

# ----- Paths -----
FELICS_ROOT ?= $(CURDIR)
CIPHER_NAME ?= ladybug-128_vavr8
CIPHER_DIR  ?= $(FELICS_ROOT)/source/ciphers/$(CIPHER_NAME)
BUILD_DIR   ?= $(CIPHER_DIR)/build

# ----- Build config -----
ARCH        ?= AVR
IMPL        ?= avr8
DEBUG       ?= 7
MCU         ?= atmega128
F_CPU       ?= 8000000

# Keep include paths out of OPTIONS (prevents path-in-filename bug in metrics script).
# Point GCC to simavr headers via CPATH instead.
SIMAVR_INC  ?= /usr/include/simavr/avr
export CPATH := $(SIMAVR_INC):$(CPATH)

# Core compiler/linker options (safe for metrics script filenames)
CFLAGS_BASE ?= -Os -funsigned-char -fno-strict-aliasing -flto -Wl,-u,vfprintf -lprintf_min
CFLAGS_CHECK?= $(CFLAGS_BASE) -DLB_TRACE -DLB_ROM_FORCE_RAM

# Scenarios to run
SCENARIOS   ?= 0 1 2 3

.PHONY: help all check run felics metrics logs clean deepclean \
        log-scenario-% one

help:
	@echo "Targets:"
	@echo "  make check           # build+run all scenarios (0..3) and save logs"
	@echo "  make one S=1         # build+run one scenario, e.g. S=1"
	@echo "  make felics          # run scripts/felics-run (metrics collection)"
	@echo "  make metrics         # alias of felics"
	@echo "  make logs            # list scenario logs"
	@echo "  make clean           # clean cipher build dir"
	@echo "  make deepclean       # git clean -xfd (be careful)"
	@echo ""
	@echo "Variables you can override:"
	@echo "  SIMAVR_INC=$(SIMAVR_INC)"
	@echo "  MCU=$(MCU)  F_CPU=$(F_CPU)  DEBUG=$(DEBUG)"
	@echo "  CFLAGS_BASE='$(CFLAGS_BASE)'"

all: check felics

# ----- Scenario runs (direct make of the cipher, with emulator) -----
check: $(SCENARIOS:%=log-scenario-%)

one: ## run one scenario: make one S=2
ifndef S
	$(error Please provide S=0..3)
endif
	$(MAKE) log-scenario-$(S)

log-scenario-%:
	@echo "== Building & running scenario $* for $(CIPHER_NAME) =="
	@$(MAKE) -C "$(BUILD_DIR)" -f ../../../common/cipher.mk \
		ARCHITECTURE=$(ARCH) \
		IMPLEMENTATION_VERSION=$(IMPL) \
		SCENARIO=$* \
		DEBUG=$(DEBUG) \
		COMPILER_OPTIONS='$(CFLAGS_CHECK)' \
		clean felics_check.elf
	@ELF="$(BUILD_DIR)/felics_check.elf"; \
	 LOG="$(BUILD_DIR)/scenario_$*.log"; \
	 if command -v run_avr >/dev/null 2>&1; then \
	   run_avr -m $(MCU) -f $(F_CPU) $$ELF | tee $$LOG; \
	 else \
	   simavr  -m $(MCU) -f $(F_CPU) $$ELF | tee $$LOG; \
	 fi

logs:
	@ls -1 "$(BUILD_DIR)"/scenario_*.log 2>/dev/null || echo "No logs yet."

# ----- Metrics (felics-run wrapper) -----
felics metrics:
	./scripts/felics-run -a $(ARCH) --options '$(CFLAGS_BASE)' $(CIPHER_NAME)

# ----- Cleaning -----
clean:
	@$(MAKE) -C "$(BUILD_DIR)" -f ../../../common/cipher.mk clean || true

deepclean:
	git clean -xfd -e .vscode -e .idea
