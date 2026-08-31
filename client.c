/*
 * client.c -- Secure command-line chat client.
 *
 * Two threads:
 *   - main thread: reads commands the user types on stdin, translates
 *     them into wire commands, encrypts (once registered) and sends them.
 *   - receiver thread: continuously reads frames from the server,
 *     decrypts them with our own key, and prints them.
 *
 * User-facing commands (typed at the prompt):
 *   REGISTER <username> KEY <key>
 *   SEND TO <username>: <message>
 *   SENDFILE TO <username>: <filename or /full/path>
 *   LIST
 *   QUIT
 *
 * File-existence / extension / size checks for SENDFILE are done locally
 * (the server has no access to the client's filesystem, so there would be
 * nothing for it to check) -- but printed with the same "server$ -"
 * prefix used in the assignment's example transcripts, for a consistent
 * look. This is a UI/design choice, documented in the README.
 */

#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "cipher.h"
#include "common.h"

static int sockfd;
static unsigned char g_key[MAX_KEY];
static size_t g_keylen = 0;
static int g_registered = 0;
static char g_username[MAX_USERNAME] = {0};
static pthread_mutex_t key_mutex = PTHREAD_MUTEX_INITIALIZER;

/* ---------------------------------------------------------------------
 * Receiver thread: prints whatever the server sends us.
 * --------------------------------------------------------------------- */

static void *receiver_thread(void *unused) {
    (void)unused;
    for (;;) {
        unsigned char *frame = NULL;
        size_t frame_len = 0;
        if (read_frame(sockfd, &frame, &frame_len) != 0) {
            printf("\n[connection closed by server]\n");
            exit(0);
        }

        pthread_mutex_lock(&key_mutex);
        unsigned char key[MAX_KEY];
        size_t keylen = g_keylen;
        memcpy(key, g_key, keylen);
        pthread_mutex_unlock(&key_mutex);

        unsigned char *plain = malloc(frame_len ? frame_len : 1);
        xor_crypt(frame, frame_len, key, keylen, plain);
        free(frame);

        if (frame_len >= 9 && memcmp(plain, "RECVFILE ", 9) == 0) {
            /* "RECVFILE <sender> <filename> <filelen>\n<filelen bytes>" */
            unsigned char *nl = memchr(plain, '\n', frame_len);
            if (!nl) {
                printf("server$ - ERROR malformed file transfer received\n");
                free(plain);
                continue;
            }
            size_t header_len = (size_t)(nl - plain);
            char header[MAX_LINE];
            size_t hcopy = header_len < sizeof(header) - 1 ? header_len : sizeof(header) - 1;
            memcpy(header, plain, hcopy);
            header[hcopy] = '\0';

            char sender[MAX_USERNAME], filename[256];
            long filelen = -1;
            if (sscanf(header, "RECVFILE %63s %255s %ld", sender, filename, &filelen) == 3 &&
                filelen >= 0 && (size_t)filelen == frame_len - header_len - 1) {
                char outname[300];
                snprintf(outname, sizeof(outname), "received_%s", filename);
                FILE *fp = fopen(outname, "wb");
                if (fp) {
                    fwrite(plain + header_len + 1, 1, (size_t)filelen, fp);
                    fclose(fp);
                    printf("%s$ - RECVFILE FROM %s: %s (%ld bytes)\n", g_username, sender, filename, filelen);
                    printf("[content saved to ./%s]\n", outname);
                } else {
                    printf("server$ - ERROR could not save incoming file %s\n", outname);
                }
            } else {
                printf("server$ - ERROR malformed file transfer received\n");
            }
        } else if (frame_len >= 5 && memcmp(plain, "FROM ", 5) == 0) {
            printf("%s$ - %.*s\n", g_username, (int)frame_len, (char *)plain);
        } else if (frame_len >= 11 && memcmp(plain, "REGISTERED ", 11) == 0) {
            printf("server$ - %.*s\n", (int)frame_len, (char *)plain);
            g_registered = 1;
        } else {
            /* ERROR ..., GOODBYE ..., ONLINE ... and anything else */
            printf("server$ - %.*s\n", (int)frame_len, (char *)plain);
        }
        free(plain);
    }
    return NULL;
}

/* ---------------------------------------------------------------------
 * Command handlers (main / stdin thread)
 * --------------------------------------------------------------------- */

static void do_register(const char *username, const char *key) {
    pthread_mutex_lock(&key_mutex);
    g_keylen = strlen(key);
    if (g_keylen >= MAX_KEY) g_keylen = MAX_KEY - 1;
    memcpy(g_key, key, g_keylen);
    strncpy(g_username, username, MAX_USERNAME - 1);
    pthread_mutex_unlock(&key_mutex);

    char msg[MAX_LINE];
    snprintf(msg, sizeof(msg), "REGISTER %s KEY %s", username, key);
    /* Bootstrap frame: sent in plaintext, by protocol necessity. */
    write_frame(sockfd, (unsigned char *)msg, strlen(msg));
}

static void send_encrypted(const unsigned char *plain, size_t len) {
    pthread_mutex_lock(&key_mutex);
    unsigned char key[MAX_KEY];
    size_t keylen = g_keylen;
    memcpy(key, g_key, keylen);
    pthread_mutex_unlock(&key_mutex);

    unsigned char *cipher = malloc(len ? len : 1);
    xor_crypt(plain, len, key, keylen, cipher);
    write_frame(sockfd, cipher, len);
    free(cipher);
}

static void send_encrypted_str(const char *text) {
    send_encrypted((const unsigned char *)text, strlen(text));
}

static void do_send(const char *target, const char *message) {
    char msg[MAX_LINE];
    int n = snprintf(msg, sizeof(msg), "SEND TO %s %s", target, message);
    if (n < 0) n = 0;
    if ((size_t)n >= sizeof(msg)) n = sizeof(msg) - 1;
    send_encrypted((unsigned char *)msg, (size_t)n);
}

static void do_sendfile(const char *target, const char *path) {
    /* Client-side checks: existence, extension, size cap. The server has
     * no way to see the client's filesystem, so these must happen here. */
    const char *dot = strrchr(path, '.');
    if (!dot || strcmp(dot, ".txt") != 0) {
        printf("server$ - ERROR only .txt files are supported\n");
        return;
    }

    FILE *fp = fopen(path, "rb");
    if (!fp) {
        printf("server$ - ERROR file not found: %s\n", path);
        return;
    }

    struct stat st;
    if (stat(path, &st) != 0 || st.st_size > MAX_FILE_SIZE) {
        fclose(fp);
        printf("server$ - ERROR file too large (max %d bytes): %s\n", MAX_FILE_SIZE, path);
        return;
    }

    long filelen = st.st_size;
    unsigned char *content = malloc((size_t)filelen);
    size_t got = fread(content, 1, (size_t)filelen, fp);
    fclose(fp);
    if ((long)got != filelen) {
        printf("server$ - ERROR could not read file: %s\n", path);
        free(content);
        return;
    }

    /* Use just the basename (no directory) when talking to the server,
     * matching the assignment's transcripts ("notes.txt" either way). */
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;

    unsigned char *msg = malloc(MAX_USERNAME + 320 + (size_t)filelen);
    int hdr_len = snprintf((char *)msg, MAX_USERNAME + 320, "SENDFILE TO %s %s %ld\n",
                            target, base, filelen);
    memcpy(msg + hdr_len, content, (size_t)filelen);
    send_encrypted(msg, (size_t)hdr_len + (size_t)filelen);

    printf("[sending %s (%ld bytes) to %s...]\n", base, filelen, target);
    free(msg);
    free(content);
}

/* Parses "TO <target>: <rest>" out of `args` (already past the verb).
 * Returns 1 on success and fills target/rest, 0 on malformed input. */
static int parse_to_target(const char *args, char *target, size_t target_cap,
                            char *rest, size_t rest_cap) {
    if (strncmp(args, "TO ", 3) != 0) return 0;
    const char *p = args + 3;
    const char *colon = strchr(p, ':');
    if (!colon) return 0;

    size_t tlen = (size_t)(colon - p);
    if (tlen == 0 || tlen >= target_cap) return 0;
    memcpy(target, p, tlen);
    target[tlen] = '\0';

    const char *msg_start = colon + 1;
    while (*msg_start == ' ') msg_start++; /* skip one or more leading spaces */
    strncpy(rest, msg_start, rest_cap - 1);
    rest[rest_cap - 1] = '\0';
    return 1;
}

/* ---------------------------------------------------------------------
 * main
 * --------------------------------------------------------------------- */

static void strip_newline(char *s) {
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r')) {
        s[--len] = '\0';
    }
}

int main(int argc, char *argv[]) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <server_ip> <port>\n", argv[0]);
        return 1;
    }
    const char *server_ip = argv[1];
    int port = atoi(argv[2]);

    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) { perror("socket"); return 1; }

    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, server_ip, &server_addr.sin_addr) <= 0) {
        fprintf(stderr, "Invalid server IP: %s\n", server_ip);
        return 1;
    }

    if (connect(sockfd, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        perror("connect");
        return 1;
    }

    printf("Connected to %s:%d. Register first: REGISTER <username> KEY <key>\n", server_ip, port);

    pthread_t rtid;
    pthread_create(&rtid, NULL, receiver_thread, NULL);

    char line[MAX_LINE];
    while (fgets(line, sizeof(line), stdin)) {
        strip_newline(line);
        if (strlen(line) == 0) continue;

        if (!g_registered) {
            /* Before registration, only REGISTER is meaningful locally. */
            char username[MAX_USERNAME], key[MAX_KEY];
            if (sscanf(line, "REGISTER %63s KEY %127s", username, key) == 2) {
                do_register(username, key);
            } else {
                printf("server$ - ERROR please REGISTER first: REGISTER <username> KEY <key>\n");
            }
            continue;
        }

        if (strncmp(line, "REGISTER ", 9) == 0) {
            printf("server$ - ERROR already registered as %s\n", g_username);
        } else if (strncmp(line, "SEND ", 5) == 0) {
            char target[MAX_USERNAME], rest[MAX_LINE];
            if (parse_to_target(line + 5, target, sizeof(target), rest, sizeof(rest))) {
                do_send(target, rest);
            } else {
                /* Doesn't match "SEND TO <user>: <msg>" -- forward the raw
                 * line as-is (still encrypted) so the SERVER is the one
                 * that rejects it. This is what actually exercises the
                 * server's malformed-input handling, per the assignment's
                 * testing requirements, rather than the client silently
                 * swallowing the mistake. */
                send_encrypted_str(line);
            }
        } else if (strncmp(line, "SENDFILE ", 9) == 0) {
            char target[MAX_USERNAME], rest[MAX_LINE];
            if (parse_to_target(line + 9, target, sizeof(target), rest, sizeof(rest))) {
                do_sendfile(target, rest);
            } else {
                send_encrypted_str(line); /* same reasoning as SEND above */
            }
        } else if (strcmp(line, "LIST") == 0) {
            send_encrypted_str("LIST");
        } else if (strcmp(line, "QUIT") == 0) {
            send_encrypted_str("QUIT");
            struct timespec ts = {0, 150000000L}; /* 150ms: let GOODBYE print */
            nanosleep(&ts, NULL);
            break;
        } else {
            /* Not a command we recognise locally either -- forward it
             * (encrypted) so the server's "unknown command" handling is
             * what actually rejects it. */
            send_encrypted_str(line);
        }
    }

    close(sockfd);
    return 0;
}
