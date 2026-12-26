# Experimental static client for MT7621. Run from src/tunvless.
# make -f build/mipsel.mk -j4 mipsel check-mipsel
# Requires GNU make, GCC for little-endian MIPS32r2 o32 (with static libc
# and libatomic), Perl, curl, sha256sum and the usual tunvless build tools.
# Tests run under qemu-mipsel. The result is out/mipsel/tunvless.
# Static glibc may need matching NSS libraries for hostname resolution.
# Use numeric upstream addresses on embedded targets without those libraries.
# Output is separate so switching between host and target never reuses objects.
override O := out/mipsel
CC = mipsel-linux-gnu-gcc
AR = mipsel-linux-gnu-gcc-ar
QEMU ?= qemu-mipsel
VERSION ?= dev-mipsel-asm
CFLAGS = -O2 -march=mips32r2 -mtune=1004kc -DFIRC_MIPSEL_ASM
include Makefile

# Keep LTO inside wolfSSL. Use the same objects in the client and the tests.
$(WOLFSSL_LIB): private CFLAGS += -O3 -flto
$(O)/scrypto.o: src/lib/mipsel_aead.h
MIPS_ASM := $(O)/chacha.o $(O)/poly1305.o
$(O)/tunvless: $(MIPS_ASM)
$(O)/tunvless: private LDFLAGS += $(MIPS_ASM) -static -latomic
MIPS_LINK := -O3 -march=mips32r2 -mtune=1004kc -flto -static -Wl,--gc-sections
MIPS_LIBS := -latomic -lm -lpthread
$(O)/mipsel-osrand.o: src/lib/osrand.c
	@mkdir -p $(@D)
	$(CC) $(ALL_CFLAGS) -c $< -o $@

.PHONY: mipsel check-mipsel
mipsel: $(O)/tunvless

# Linux v6.12 arch/mips/crypto. Keep the upstream notices in both files.
# chacha-core.S (MIT), poly1305-mips.pl (BSD-3-Clause).
MIPS_URL := https://raw.githubusercontent.com/torvalds/linux/v6.12/arch/mips/crypto
$(O)/chacha-core.S: digest := a06cecb47add1c9d5d893224c6c147fe29016e551f5eddb840ad011ad7a4621a
$(O)/poly1305-mips.pl: digest := c39177e915e7e5eee223ea4fe12968d1638d4968fa7424fe5b584b340fd4ff25
$(O)/chacha-core.S $(O)/poly1305-mips.pl: FORCE
	@mkdir -p $(@D)
	@if ! test -f $@; then curl -fsSL --retry 2 "$(MIPS_URL)/$(@F)" -o $@.tmp && mv $@.tmp $@; fi
	@echo "$(digest)  $@" | sha256sum -c -

$(O)/chacha.o: $(O)/chacha-core.S
	$(CC) $(CFLAGS) -c $< -o $@
$(O)/poly1305.o: $(O)/poly1305-mips.pl
	perl $< o32 $(O)/poly1305.S
	$(CC) $(CFLAGS) -c $(O)/poly1305.S -o $@

$(O)/%match.o: tests/%match.c $(HDR)
	@mkdir -p $(@D)
	$(CC) $(ALL_CFLAGS) -Itests -c $< -o $@
$(O)/%match: $(O)/%match.o $(O)/scrypto.o $(O)/mipsel-osrand.o $(MIPS_ASM) $(WOLFSSL_LIB)
	$(CC) $(MIPS_LINK) -o $@ $^ $(MIPS_LIBS)
check-mipsel: $(O)/scryptomatch $(O)/mipselmatch
	$(QEMU) $(O)/scryptomatch
	$(QEMU) $(O)/mipselmatch
