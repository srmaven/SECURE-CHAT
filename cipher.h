/*
 * cipher.h -- Repeating-Key XOR cipher.
 *
 * How it works: each byte of the input is XORed with a byte of the key,
 * cycling the key over and over (key[0], key[1], ..., key[keylen-1],
 * key[0], key[1], ...) until every input byte has been processed.
 *
 *     out[i] = in[i] XOR key[i mod keylen]
 *
 * XOR is its own inverse (a XOR b XOR b == a), so encryption and
 * decryption are the exact same operation -- xor_crypt() is used for both.
 * This works on ANY byte value (text, binary file content, etc.), which is
 * why it satisfies the "arbitrary printable text" and binary-safe file
 * transfer requirements without any special-casing.
 *
 * Known weakness (documented for the README): repeating-key XOR is
 * vulnerable to frequency analysis / Kasiski-style attacks once an
 * attacker has enough ciphertext, because the same key byte is reused
 * every `keylen` bytes. Two ciphertexts encrypted with the same key can
 * also be XORed together to cancel the key out entirely. It is fine for
 * a class exercise, but not for real-world secrecy.
 */

#ifndef CIPHER_H
#define CIPHER_H

#include <stddef.h>

/* Encrypts or decrypts `len` bytes from `in` into `out` using `key`
 * (repeating as needed). `in` and `out` may be the same buffer.
 * If keylen == 0, this is a no-op copy (treated as "no key configured"). */
void xor_crypt(const unsigned char *in, size_t len,
                const unsigned char *key, size_t keylen,
                unsigned char *out);

#endif /* CIPHER_H */
