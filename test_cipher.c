/*
 * test_cipher.c -- standalone round-trip test for xor_crypt(), independent
 * of any networking. Satisfies the assignment's "round-trip test of the
 * encrypt/decrypt function alone" testing requirement.
 *
 * Build:  make test
 * Run:    ./test_cipher
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "cipher.h"

static int run_case(const char *label, const unsigned char *plain, size_t len,
                     const unsigned char *key, size_t keylen) {
    unsigned char *cipher = malloc(len ? len : 1);
    unsigned char *decrypted = malloc(len ? len : 1);

    xor_crypt(plain, len, key, keylen, cipher);
    xor_crypt(cipher, len, key, keylen, decrypted);

    int ok = (len == 0) || (memcmp(plain, decrypted, len) == 0);
    /* Also sanity-check that (for non-empty input with a real key) the
     * ciphertext actually differs from the plaintext -- a cipher that
     * "encrypts" to identical bytes would be a red flag. */
    int changed = (len == 0 || keylen == 0) ? 1 : (memcmp(plain, cipher, len) != 0);

    printf("[%s] round-trip: %-4s  ciphertext-differs: %-4s\n",
           label, ok ? "PASS" : "FAIL", changed ? "yes" : "no");

    free(cipher);
    free(decrypted);
    return ok && changed;
}

int main(void) {
    int all_ok = 1;
    const unsigned char key[] = "7f3a9c";
    size_t keylen = strlen((const char *)key);

    /* Empty input */
    all_ok &= run_case("empty", (const unsigned char *)"", 0, key, keylen);

    /* Short input */
    const char *short_in = "Hi!";
    all_ok &= run_case("short", (const unsigned char *)short_in, strlen(short_in), key, keylen);

    /* Long input (longer than the key, wraps many times) */
    char long_in[5000];
    for (int i = 0; i < 5000; i++) long_in[i] = (char)('a' + (i % 26));
    all_ok &= run_case("long", (const unsigned char *)long_in, sizeof(long_in), key, keylen);

    /* Special characters: newlines, nulls, high-bit bytes, unicode-ish */
    unsigned char special[] = {
        'h', 'e', 'l', 'l', 'o', '\n', '\t', 0x00, 0xFF, 0x80,
        '"', '\'', '\\', ':', ';', 0x01, 0x1B, 0xE2, 0x82, 0xAC /* '€' in UTF-8 */
    };
    all_ok &= run_case("special-chars", special, sizeof(special), key, keylen);

    /* Key longer than input */
    const char *tiny = "x";
    const unsigned char longkey[] = "aVeryLongRepeatingKeyThatIsLongerThanTheInput";
    all_ok &= run_case("key-longer-than-input", (const unsigned char *)tiny, 1,
                        longkey, strlen((const char *)longkey));

    printf("\n%s\n", all_ok ? "ALL TESTS PASSED" : "SOME TESTS FAILED");
    return all_ok ? 0 : 1;
}
