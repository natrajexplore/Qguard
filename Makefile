# QGuard - zero-trust in-vehicle network gateway for QNX 8.0
#
#   source ~/qnx800/qnxsdp-env.sh      # sets QNX_HOST / QNX_TARGET, puts qcc on PATH
#   make                               # x86_64 target (QEMU image from mkqnximage)
#   make ARCH=aarch64le                # Raspberry Pi 4 / other aarch64 boards
#   make host-test                     # unit tests + full attack scenario on the host
#   make soak                          # scenario replayed with 300 random jitter seeds
#   make sanitize                      # every host test under ASan + UBSan
#   make fuzz                          # randomized robustness run of parser + engine
#   make analyze                       # gcc -fanalyzer (+ cppcheck if installed)
#   make check                         # host-test + sanitize + fuzz (what CI runs)
#   make deploy TARGET=<ip>            # scp binaries + policy + demo to the target
#
# SPDX-License-Identifier: MIT

ARCH       ?= x86_64
TARGET     ?= qnx-target
TARGET_USER?= root
TARGET_DIR ?= /tmp/qguard

ifeq ($(ARCH),x86_64)
  VARIANT := gcc_ntox86_64
else ifeq ($(ARCH),aarch64le)
  VARIANT := gcc_ntoaarch64le
else
  $(error ARCH must be x86_64 or aarch64le)
endif

QCC      := qcc -V$(VARIANT)
WARN     := -Wall -Wextra -Wformat=2 -Wshadow -Wpointer-arith -Wstrict-prototypes \
            -Wmissing-prototypes -Wvla
# Exploit mitigations: stack canaries, fortified libc calls, PIE, full RELRO.
# Override with `make HARDEN= HARDEN_LD=` if a toolchain rejects one of them.
HARDEN   ?= -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE
HARDEN_LD?= -pie -Wl,-z,relro -Wl,-z,now
CFLAGS   := -std=gnu11 -O2 -g $(WARN) $(HARDEN) -Iinclude -Icore -Iqnx
LDFLAGS  := $(HARDEN_LD)
LDLIBS   := -lm
OUT      := build/$(ARCH)

CORE_SRC := core/qg_policy.c core/qg_engine.c core/qg_sha256.c
CORE_HDR := core/qg_policy.h core/qg_engine.h core/qg_hist.h core/qg_payload.h \
            core/qg_sha256.h include/qguard_proto.h

BINS := $(OUT)/qguardd $(OUT)/ecu_sim $(OUT)/qg_attack

.PHONY: all clean host-test soak sanitize fuzz fuzz-libfuzzer analyze check deploy check-sdp py-test

all: check-sdp $(BINS)

check-sdp:
	@command -v qcc >/dev/null 2>&1 || { \
	  echo "qcc not found: run 'source <sdp>/qnxsdp-env.sh' first (QNX SDP 8.0)"; exit 1; }

$(OUT):
	mkdir -p $@

$(OUT)/qguardd: qnx/qguardd.c qnx/qg_resmgr.c qnx/qg_shared.h $(CORE_SRC) $(CORE_HDR) | $(OUT)
	$(QCC) $(CFLAGS) $(LDFLAGS) -o $@ qnx/qguardd.c qnx/qg_resmgr.c $(CORE_SRC) $(LDLIBS)

$(OUT)/ecu_sim: qnx/ecu_sim.c qnx/qg_client.h $(CORE_SRC) $(CORE_HDR) | $(OUT)
	$(QCC) $(CFLAGS) $(LDFLAGS) -o $@ qnx/ecu_sim.c $(CORE_SRC) $(LDLIBS)

$(OUT)/qg_attack: qnx/qg_attack.c qnx/qg_client.h $(CORE_SRC) $(CORE_HDR) | $(OUT)
	$(QCC) $(CFLAGS) $(LDFLAGS) -o $@ qnx/qg_attack.c $(CORE_SRC) $(LDLIBS)

# The decision engine is plain C11, so it is tested on the development host.
HOST_CFLAGS := -std=gnu11 -O2 $(WARN) -Werror -Icore
SAN_CFLAGS  := -std=gnu11 -O1 -g $(WARN) -Werror -Icore \
               -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer

build/host/test_core: $(CORE_SRC) $(CORE_HDR) tests/test_core.c
	mkdir -p build/host
	$(CC) $(HOST_CFLAGS) $(CORE_SRC) tests/test_core.c -lm -o $@

build/host/test_scenario: $(CORE_SRC) $(CORE_HDR) tests/test_scenario.c
	mkdir -p build/host
	$(CC) $(HOST_CFLAGS) $(CORE_SRC) tests/test_scenario.c -lm -o $@

build/host/test_fuzz: $(CORE_SRC) $(CORE_HDR) tests/test_fuzz.c
	mkdir -p build/host
	$(CC) $(HOST_CFLAGS) $(CORE_SRC) tests/test_fuzz.c -lm -o $@

host-test: build/host/test_core build/host/test_scenario
	./build/host/test_core
	./build/host/test_scenario

soak: build/host/test_scenario
	@pass=0; fail=0; for s in $$(seq 1 300); do \
	  if ./build/host/test_scenario $$((s * 7919 + 13)) >/dev/null 2>&1; \
	  then pass=$$((pass + 1)); else fail=$$((fail + 1)); echo "seed $$((s * 7919 + 13)) failed"; fi; \
	done; echo "soak: $$pass passed, $$fail failed (300 seeds)"

# Memory and undefined-behaviour safety of the whole core under every test.
sanitize:
	mkdir -p build/san
	$(CC) $(SAN_CFLAGS) $(CORE_SRC) tests/test_core.c -lm -o build/san/test_core
	$(CC) $(SAN_CFLAGS) $(CORE_SRC) tests/test_scenario.c -lm -o build/san/test_scenario
	$(CC) $(SAN_CFLAGS) $(CORE_SRC) tests/test_fuzz.c -lm -o build/san/test_fuzz
	./build/san/test_core
	./build/san/test_scenario
	./build/san/test_fuzz 20000

# Randomized robustness: mutated policies and hostile frame streams, with
# invariant checks after every frame. With clang, `make fuzz-libfuzzer` builds
# a coverage-guided libFuzzer target from the same source file.
fuzz: build/host/test_fuzz
	./build/host/test_fuzz 200000

fuzz-libfuzzer:
	mkdir -p build/fuzz
	clang -std=gnu11 -O1 -g -Icore -DQG_LIBFUZZER -fsanitize=fuzzer,address,undefined \
	  $(CORE_SRC) tests/test_fuzz.c -lm -o build/fuzz/qg_fuzz
	@echo "run: ./build/fuzz/qg_fuzz -max_total_time=300"

analyze:
	@for f in $(CORE_SRC); do \
	  $(CC) -std=gnu11 -O1 -fanalyzer $(WARN) -Werror -Icore -c $$f -o /dev/null || exit 1; \
	done; echo "gcc -fanalyzer: clean"
	@if command -v cppcheck >/dev/null 2>&1; then \
	  cppcheck --enable=warning,portability,performance --error-exitcode=1 --inline-suppr \
	    --suppress=missingIncludeSystem --check-level=exhaustive -q -Icore core tests \
	    && echo "cppcheck: clean"; \
	else echo "(cppcheck not installed: skipped)"; fi

# SOC forwarder (Python, standard library only)
PYTHON ?= python3
py-test:
	$(PYTHON) -m unittest discover -s tests -p "test_*.py" -v

check: host-test sanitize fuzz

deploy: all
	ssh $(TARGET_USER)@$(TARGET) "mkdir -p $(TARGET_DIR) && chmod 0755 $(TARGET_DIR)"
	scp $(BINS) policy/*.policy scripts/demo.sh scripts/qgtop.sh tools/qg_soc_forward.py \
	  $(TARGET_USER)@$(TARGET):$(TARGET_DIR)/
	# qguardd refuses policy files that a non-root user could modify
	ssh $(TARGET_USER)@$(TARGET) "chmod 0644 $(TARGET_DIR)/*.policy"
	@echo "deployed to $(TARGET):$(TARGET_DIR)  ->  ssh $(TARGET_USER)@$(TARGET) 'cd $(TARGET_DIR) && sh demo.sh'"

clean:
	rm -rf build
