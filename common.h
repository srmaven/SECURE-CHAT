/*
 * common.h -- shared constants and the length-prefixed "frame" wire format
 * used by both client.c and server.c.
 *
 * Why length-prefixed framing?
 * Encrypted bytes (ciphertext) can contain ANY byte value, including '\n'
 * and '\0'. A line-based protocol (read-until-newline) would break the
 * moment a ciphertext byte happened to equal '\n'. So every message on the
 * wire is sent as:
 *
 *     <decimal length in ASCII>\n<exactly that many raw bytes>
 *
 * The length line itself is always plain ASCII digits, so it is safe to
 * read byte-by-byte until '\n'. The payload after it is read as an exact
 * byte count, never scanned for delimiters, so it is completely binary
 * safe. This one framing format is reused for plaintext (REGISTER) and
 * ciphertext (everything else), which keeps client and server simple.
 */

#ifndef COMMON_H
#define COMMON_H

#include <stddef.h>

/* ---- Protocol limits ---- */
#define MAX_USERNAME     64          /* incl. null terminator            */
#define MAX_KEY          128         /* incl. null terminator            */
#define MAX_LINE         4096        /* max size of a non-file command   */
#define MAX_FILE_SIZE    (1024 * 1024)          /* 1 MB file transfer cap */
#define MAX_FRAME_LEN    (MAX_FILE_SIZE + 4096) /* file + header overhead */
#define MAX_CLIENTS      64

/* Reads one length-prefixed frame from a socket.
 * On success: *out points to a malloc'd buffer of *out_len bytes
 * (caller must free it) and 0 is returned.
 * On error / clean disconnect / malformed length header: returns -1 and
 * *out / *out_len are left untouched. Never crashes on bad input. */
int read_frame(int sockfd, unsigned char **out, size_t *out_len);

/* Writes one length-prefixed frame to a socket. Returns 0 on success,
 * -1 on any socket error. */
int write_frame(int sockfd, const unsigned char *data, size_t len);

/* Loops over send() until all `len` bytes are written or an error occurs.
 * Returns 0 on success, -1 on error. */
int send_all(int sockfd, const unsigned char *data, size_t len);

#endif /* COMMON_H */
