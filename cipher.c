#include "cipher.h"

void xor_crypt(const unsigned char *in, size_t len,
                const unsigned char *key, size_t keylen,
                unsigned char *out) {
    if (keylen == 0) {
        for (size_t i = 0; i < len; i++) out[i] = in[i];
        return;
    }
    for (size_t i = 0; i < len; i++) {
        out[i] = in[i] ^ key[i % keylen];
    }
}
