/* Reference encryption stays in wolfSSL. Exercise in-place decryption,
 * adjacent tags, all final block lengths and both dispatch boundaries. */
#include <stdio.h>
#include <stddef.h>
#include <string.h>
#include "scrypto.h"
#include "tls13.h"

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "line %d: %s\n", __LINE__, #expr); return 1; } } while (0)
enum { MAX = 16641 };
static unsigned char plain[MAX], cipher[MAX + 16], space[MAX + 16 + 32];

int main(void) {
    struct sc_aead key;
    unsigned char k[32], nonce[12] = {0};
    const int sizes[] = {1, 63, 64, 4095, 8191, 8192, 8193, 16385, 16640, 16641};
    CHECK((offsetof(struct tls13, rbuf) + 5) % 4 == 0);
    for (unsigned i = 0; i < sizeof k; i++) k[i] = (unsigned char)(13 * i + 1);
    for (unsigned i = 0; i < MAX; i++) plain[i] = (unsigned char)(39 * i + 73);
    CHECK(sc_aead_setkey(&key, SC_CHACHA20_POLY1305, k) == 0);
    for (unsigned j = 0; j < 64 + sizeof sizes / sizeof *sizes; j++) {
        unsigned n = j < 64 ? 4096 + j : (unsigned)sizes[j - 64];
        unsigned char aad[] = {23, 3, 3, (unsigned char)((n + 16) >> 8), (unsigned char)(n + 16)};
        nonce[11] = (unsigned char)j;
        memcpy(cipher, plain, n);
        CHECK(sc_aead_seal(&key, nonce, aad, 5, cipher, n, cipher + n) == 0);
        for (unsigned offset = 1; offset <= 16; offset++) {
            unsigned char *p = space + offset;
            p[-1] = p[n + 16] = 0x5a;
            for (int bad = 0; bad < 3; bad++) {
                memcpy(p, cipher, n + 16);
                if (bad == 0) p[n] ^= 1;
                if (bad == 1) p[n - 1] ^= 1;
                if (bad == 2) aad[0] ^= 1;
                CHECK(sc_aead_open(&key, nonce, aad, 5, p, n, p + n) == SC_EAUTH);
                if (bad == 2) aad[0] ^= 1;
                for (unsigned i = 0; i < n; i++) CHECK(p[i] == 0);
            }
            memcpy(p, cipher, n + 16);
            CHECK(sc_aead_open(&key, nonce, aad, 5, p, n, p + n) == 0);
            CHECK(memcmp(p, plain, n) == 0);
            CHECK(memcmp(p + n, cipher + n, 16) == 0);
            CHECK(p[-1] == 0x5a && p[n + 16] == 0x5a);
        }
    }
    sc_aead_free(&key);
    puts("mipselmatch: all offsets, tails, boundaries and invalid records passed");
    return 0;
}
