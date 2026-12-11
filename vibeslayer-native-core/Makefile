ROOT_DIR := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
BIN_DIR  := $(ROOT_DIR)/bin
REPO_ROOT := $(abspath $(ROOT_DIR)/..)
CARGO_TARGET_DIR ?= $(REPO_ROOT)/target
ARCH := $(shell uname -m)

ifeq ($(ARCH),x86_64)
  CET_CFLAGS := -fcf-protection=full
else
  CET_CFLAGS :=
endif

RUST_SRCS := $(wildcard $(REPO_ROOT)/Cargo.toml $(REPO_ROOT)/Cargo.lock $(REPO_ROOT)/crates/*/Cargo.toml $(REPO_ROOT)/crates/*/build.rs $(REPO_ROOT)/crates/*/src/*.rs $(ROOT_DIR)/rust_core/Cargo.toml $(ROOT_DIR)/rust_core/src/*.rs)

.PHONY: all windows cross test bench clean

# Default target builds native host Linux artifacts from the single audited Rust/ring core
all: $(BIN_DIR)/vibeslayer $(BIN_DIR)/vibe-slayer $(BIN_DIR)/libvibeslayer.so $(BIN_DIR)/libvibeslayer.a $(BIN_DIR)/test_c_sdk

# Optional Windows PE32+ cross-build (requires rustup target x86_64-pc-windows-gnu + x86_64-w64-mingw32-gcc)
windows: $(BIN_DIR)/vibeslayer.exe $(BIN_DIR)/vibe-slayer.exe $(BIN_DIR)/vibeslayer.dll $(BIN_DIR)/win64/libvibeslayer.a

cross: all windows

$(BIN_DIR):
	mkdir -p $(BIN_DIR)

$(BIN_DIR)/vibeslayer: $(RUST_SRCS) | $(BIN_DIR)
	cargo build --locked --release --manifest-path $(REPO_ROOT)/Cargo.toml --target-dir $(CARGO_TARGET_DIR) -p vibeslayer-core -p vs-ffi
	cp $(CARGO_TARGET_DIR)/release/vibe-slayer $@
	chmod +x $@

$(BIN_DIR)/vibe-slayer: $(BIN_DIR)/vibeslayer | $(BIN_DIR)
	cp $< $@
	chmod +x $@

$(BIN_DIR)/vibeslayer.exe: $(RUST_SRCS) | $(BIN_DIR)
	cargo build --locked --release --target x86_64-pc-windows-gnu --manifest-path $(REPO_ROOT)/Cargo.toml --target-dir $(CARGO_TARGET_DIR) -p vibeslayer-core -p vs-ffi
	cp $(CARGO_TARGET_DIR)/x86_64-pc-windows-gnu/release/vibe-slayer.exe $@

$(BIN_DIR)/vibe-slayer.exe: $(BIN_DIR)/vibeslayer.exe | $(BIN_DIR)
	cp $< $@

$(BIN_DIR)/libvibeslayer.so: $(BIN_DIR)/vibeslayer | $(BIN_DIR)
	@if [ ! -f "$(CARGO_TARGET_DIR)/release/libvibeslayer.so" ]; then \
		cargo build --locked --release --manifest-path $(REPO_ROOT)/Cargo.toml --target-dir $(CARGO_TARGET_DIR) -p vs-ffi; \
	fi
	cp $(CARGO_TARGET_DIR)/release/libvibeslayer.so $@

$(BIN_DIR)/libvibeslayer.a: $(BIN_DIR)/libvibeslayer.so | $(BIN_DIR)
	@if [ ! -f "$(CARGO_TARGET_DIR)/release/libvibeslayer.a" ]; then \
		cargo build --locked --release --manifest-path $(REPO_ROOT)/Cargo.toml --target-dir $(CARGO_TARGET_DIR) -p vs-ffi; \
	fi
	cp $(CARGO_TARGET_DIR)/release/libvibeslayer.a $@

$(BIN_DIR)/vibeslayer.dll: $(BIN_DIR)/vibeslayer.exe | $(BIN_DIR)
	@if [ ! -f "$(CARGO_TARGET_DIR)/x86_64-pc-windows-gnu/release/vibeslayer.dll" ]; then \
		cargo build --locked --release --target x86_64-pc-windows-gnu --manifest-path $(REPO_ROOT)/Cargo.toml --target-dir $(CARGO_TARGET_DIR) -p vs-ffi; \
	fi
	cp $(CARGO_TARGET_DIR)/x86_64-pc-windows-gnu/release/vibeslayer.dll $@

$(BIN_DIR)/win64/libvibeslayer.a: $(BIN_DIR)/vibeslayer.dll | $(BIN_DIR)
	mkdir -p $(BIN_DIR)/win64
	@if [ ! -f "$(CARGO_TARGET_DIR)/x86_64-pc-windows-gnu/release/libvibeslayer.a" ]; then \
		cargo build --locked --release --target x86_64-pc-windows-gnu --manifest-path $(REPO_ROOT)/Cargo.toml --target-dir $(CARGO_TARGET_DIR) -p vs-ffi; \
	fi
	cp $(CARGO_TARGET_DIR)/x86_64-pc-windows-gnu/release/libvibeslayer.a $@

$(BIN_DIR)/test_c_sdk: $(BIN_DIR)/libvibeslayer.so $(ROOT_DIR)/sdk_c/test_c_sdk.c $(ROOT_DIR)/sdk_c/vibeslayer.h | $(BIN_DIR)
	gcc -O3 -std=c99 -fPIE -pie -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 $(CET_CFLAGS) -Wl,-z,relro,-z,now -Wall -Wextra -Werror $(ROOT_DIR)/sdk_c/test_c_sdk.c -L$(BIN_DIR) -lvibeslayer -Wl,-rpath,'$$ORIGIN' -o $@
	strip -s $@

test: all
	cargo clippy --locked --workspace --all-targets --manifest-path $(REPO_ROOT)/Cargo.toml -- -D warnings
	cargo test --locked --workspace --release --manifest-path $(REPO_ROOT)/Cargo.toml
	node --test $(ROOT_DIR)/tests/test_v2_polyglot.js

bench: all
	cargo test --locked --workspace --release --manifest-path $(REPO_ROOT)/Cargo.toml -- --nocapture

clean:
	rm -rf $(BIN_DIR) $(REPO_ROOT)/vibe-slayer
	cargo clean --manifest-path $(REPO_ROOT)/Cargo.toml
