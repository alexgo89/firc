/* Included only by scrypto.c. The assembly expects the o32 ABI and the
 * 16-word IETF state layout from wolfSSL 5.9.4. No streaming calls here. */
#if !defined(__MIPSEL__) || !defined(__mips__) || __mips_isa_rev != 2 || _MIPS_SIM != _ABIO32
#error "FIRC_MIPSEL_ASM requires MIPS32r2 little endian o32"
#endif
_Static_assert(sizeof(word32) == 4 && sizeof(((ChaCha *)0)->X) == 64, "ChaCha layout");

extern int poly1305_init(void *, const byte *);
extern void poly1305_blocks(void *, const byte *, size_t, unsigned);
extern void poly1305_emit(void *, byte *, const byte *);
extern void chacha_crypt_arch(word32 *, byte *, const byte *, unsigned, int);

/* RFC 8439 section 2.8. The caller limits the length to 4096..16640 and
 * the AAD to five bytes. Only the low two bytes of the lengths can be set. */
static int mipsel_open(ChaCha *c, const byte nonce[12], const byte *aad,
                       byte *data, word32 n, const byte tag[16]) {
    _Alignas(16) word32 ctx[16];
    _Alignas(16) byte pk[32] = {0}, head[16] = {0}, tail[32] = {0}, mac[16];
    unsigned rem = n % 16, len = rem ? 32 : 16;
    int rc = SC_ECRYPTO;

    /* Block zero generates the one-time key. The payload starts at block one. */
    if (wc_Chacha_SetIV(c, nonce, 0) || wc_Chacha_Process(c, pk, pk, sizeof pk) ||
        wc_Chacha_SetIV(c, nonce, 1)) goto done;

    /* Padded AAD, ciphertext, optional padded last block, LE64 lengths. */
    memcpy(head, aad, 5);
    if (rem) memcpy(tail, data + n - rem, rem);
    tail[len - 16] = 5;
    tail[len - 8] = (byte)n;
    tail[len - 7] = (byte)(n >> 8);
    poly1305_init(ctx, pk);
    poly1305_blocks(ctx, head, sizeof head, 1);
    poly1305_blocks(ctx, data, n - rem, 1);
    poly1305_blocks(ctx, tail, len, 1);
    poly1305_emit(ctx, mac, pk + 16);
    if (wc_ChaCha20Poly1305_CheckTag(tag, mac) != 0) {
        rc = SC_EAUTH;
        goto done;
    }
    chacha_crypt_arch(c->X, data, data, n, 20);
    rc = 0;
done:
    wc_ForceZero(mac, sizeof mac);
    wc_ForceZero(ctx, sizeof ctx);
    wc_ForceZero(pk, sizeof pk);
    if (rc) wc_ForceZero(data, n);
    return rc;
}
