# Albularyo - works with GNU Make 3.81 (macOS) and newer.
# All paths are relative, so the checkout may live under a path with spaces.

CC       ?= cc
PYTHON   ?= python3
BUILD    ?= build
BIN      ?= albularyo
OPT      ?= -O2 -g
SANITIZE ?=

CFLAGS   ?= $(OPT)
ALL_CFLAGS = -std=c11 -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion \
             $(CFLAGS) $(SANITIZE)
ALL_CPPFLAGS = -D_POSIX_C_SOURCE=200809L -Isrc $(CPPFLAGS)
ALL_LDFLAGS  = $(LDFLAGS) $(SANITIZE)

LIB_SRC := $(filter-out src/main.c,$(wildcard src/*.c))
LIB_OBJ := $(LIB_SRC:src/%.c=$(BUILD)/%.o)
SAN_FLAGS = -fsanitize=address,undefined -fno-sanitize-recover=all \
            -fno-omit-frame-pointer

.DELETE_ON_ERROR:
.PHONY: all test bench dataset demo readme check sanitize sanitize-run serve \
        clean help

all: $(BIN)

$(BIN): $(BUILD)/main.o $(LIB_OBJ)
	$(CC) $(ALL_CFLAGS) -o $@ $^ $(ALL_LDFLAGS)

$(BUILD)/%.o: src/%.c Makefile | $(BUILD)
	$(CC) $(ALL_CPPFLAGS) $(ALL_CFLAGS) -MMD -MP -c -o $@ $<

$(BUILD)/%.o: tests/%.c Makefile | $(BUILD)
	$(CC) $(ALL_CPPFLAGS) $(ALL_CFLAGS) -MMD -MP -c -o $@ $<

$(BUILD)/test_albularyo $(BUILD)/benchmark: $(BUILD)/%: $(BUILD)/%.o $(LIB_OBJ)
	$(CC) $(ALL_CFLAGS) -o $@ $^ $(ALL_LDFLAGS)

$(BUILD):
	mkdir -p $@

test: $(BUILD)/test_albularyo
	$(BUILD)/test_albularyo

bench: $(BUILD)/benchmark
	@mkdir -p web/data docs
	$(BUILD)/benchmark samples --json web/data/metrics.json --markdown docs/benchmark.md

check: test bench

dataset:
	$(PYTHON) tests/generate_dataset.py

# demo.js lets the web UI open from file://, where fetch() is blocked.
demo: $(BIN) bench
	./$(BIN) --quiet --year 2026 --json web/data/report.json samples/demo.log
	{ printf 'window.ALBULARYO_DEMO = { "report": ' && \
	  cat web/data/report.json && \
	  printf ', "metrics": ' && \
	  cat web/data/metrics.json && \
	  printf ' };\n'; } > web/data/demo.js

readme:
	$(PYTHON) tests/embed_metrics.py

sanitize:
	$(MAKE) BUILD=build/sanitize BIN=build/sanitize/albularyo OPT="-O1 -g" \
	  SANITIZE="$(SAN_FLAGS)" sanitize-run

sanitize-run: $(BIN) $(BUILD)/test_albularyo
	$(BUILD)/test_albularyo
	@for log in samples/*.log; do \
	  echo "sanitize: $$log"; \
	  ./$(BIN) --year 2026 --json $(BUILD)/report.json "$$log" > /dev/null || exit 1; \
	done

serve:
	$(PYTHON) -m http.server 8000 --bind 127.0.0.1 --directory web

clean:
	rm -rf build albularyo

help:
	@echo "make           build ./albularyo"
	@echo "make test      run the C unit tests"
	@echo "make bench     measure accuracy on the labeled logs in samples/"
	@echo "make check     test + bench"
	@echo "make sanitize  tests and sample logs under ASan and UBSan"
	@echo "make demo      refresh the data shown by the web UI"
	@echo "make dataset   regenerate the synthetic logs"
	@echo "make readme    embed the latest metrics in README.md"
	@echo "make serve     serve the web UI on http://localhost:8000"
	@echo "make clean     remove build outputs"

-include $(wildcard $(BUILD)/*.d)
