/*
 * server.c -- Secure command-line chat server.
 *
 * Concurrency model: thread-per-connection (pthreads). Each accepted
 * connection gets its own detached thread running handle_client(). A
 * shared client table (array of ClientConn) is protected by a single
 * mutex (clients_mutex) for lookups/inserts/removals, and each slot has
 * its own send_mutex so that two threads relaying messages to the same
 * recipient at the same time can't interleave their frame bytes on the
 * wire. Thread-per-connection was chosen over select()/epoll() because
 * with a small number of chatty clients (this assignment's scale) it is
 * far simpler to reason about and to keep the routing code readable,
 * at the cost of one OS thread per connected client -- a trade-off that
 * is explained in the README.
 *
 * Wire protocol (see common.h for framing):
 *   - The very first frame from a fresh connection MUST be a plaintext
 *     REGISTER command (no key exists yet to encrypt it with -- this
 *     bootstrap step is the one deliberate exception to "nothing travels
 *     as plaintext", documented in the README).
 *   - The server's reply to that REGISTER (REGISTERED or ERROR) is
 *     encrypted with the key the client just proposed, so the client can
 *     decrypt it immediately even though the server may have rejected
 *     the username.
 *   - Every frame after a successful registration is ciphertext,
 *     encrypted/decrypted with the sender's own registered key.
 */

#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "cipher.h"
#include "common.h"

typedef struct {
    int active;                     /* slot in use? */
    int sockfd;
    char username[MAX_USERNAME];
    unsigned char key[MAX_KEY];
    size_t keylen;
} ClientConn;

static ClientConn clients[MAX_CLIENTS];
static pthread_mutex_t clients_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t send_mutex[MAX_CLIENTS];

/* ---------------------------------------------------------------------
 * Small helpers
 * --------------------------------------------------------------------- */

/* Case-sensitive "does buf (of length buflen) start with prefix?" that
 * never reads past buflen, and is safe even if buf is not null-terminated
 * (decrypted buffers holding file content may contain embedded NULs). */
static int starts_with(const unsigned char *buf, size_t buflen, const char *prefix) {
    size_t plen = strlen(prefix);
    if (buflen < plen) return 0;
    return memcmp(buf, prefix, plen) == 0;
}

/* Encrypts `plain` (len bytes) with the given key and writes it as one
 * frame to sockfd. Serialised per-slot via send_mutex so concurrent
 * senders to the same recipient never interleave. Returns 0/-1. */
static int send_encrypted_to_slot(int slot_idx, int sockfd,
                                   const unsigned char *key, size_t keylen,
                                   const unsigned char *plain, size_t len) {
    unsigned char *cipher = malloc(len ? len : 1);
    if (!cipher) return -1;
    xor_crypt(plain, len, key, keylen, cipher);

    pthread_mutex_lock(&send_mutex[slot_idx]);
    int rc = write_frame(sockfd, cipher, len);
    pthread_mutex_unlock(&send_mutex[slot_idx]);

    free(cipher);
    return rc;
}

static int send_encrypted_str_to_slot(int slot_idx, int sockfd,
                                       const unsigned char *key, size_t keylen,
                                       const char *text) {
    return send_encrypted_to_slot(slot_idx, sockfd, key, keylen,
                                   (const unsigned char *)text, strlen(text));
}

/* Finds an active, registered client by username. Caller must hold
 * clients_mutex. Returns slot index or -1. */
static int find_client_locked(const char *username) {
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (clients[i].active && strcmp(clients[i].username, username) == 0) {
            return i;
        }
    }
    return -1;
}

/* ---------------------------------------------------------------------
 * Per-connection thread
 * --------------------------------------------------------------------- */

typedef struct {
    int sockfd;
    struct sockaddr_in addr;
} ThreadArg;

static void *handle_client(void *arg_ptr) {
    ThreadArg *arg = (ThreadArg *)arg_ptr;
    int sockfd = arg->sockfd;
    free(arg_ptr);

    int my_slot = -1;             /* index into clients[], once registered */
    int registered = 0;
    unsigned char my_key[MAX_KEY];
    size_t my_keylen = 0;
    char my_username[MAX_USERNAME] = {0};

    for (;;) {
        unsigned char *frame = NULL;
        size_t frame_len = 0;

        if (read_frame(sockfd, &frame, &frame_len) != 0) {
            /* Peer disconnected abruptly, sent garbage we couldn't frame,
             * or sent an oversized frame. Either way: clean up and stop
             * serving this client without touching anyone else. */
            break;
        }

        if (!registered) {
            /* ---- Bootstrap phase: only REGISTER is accepted, in
             * plaintext. ---- */
            if (!starts_with(frame, frame_len, "REGISTER ")) {
                const char *err = "ERROR you must REGISTER first";
                /* No key exists yet at all, so this one has to go out in
                 * plaintext -- documented as a limitation in the README. */
                write_frame(sockfd, (const unsigned char *)err, strlen(err));
                free(frame);
                continue;
            }

            /* Copy into a bounded, null-terminated buffer so we can use
             * sscanf safely (REGISTER's payload is always plain text). */
            char line[MAX_LINE];
            size_t copy_len = frame_len < sizeof(line) - 1 ? frame_len : sizeof(line) - 1;
            memcpy(line, frame, copy_len);
            line[copy_len] = '\0';
            free(frame);

            char username[MAX_USERNAME];
            char keystr[MAX_KEY];
            int n = sscanf(line, "REGISTER %63s KEY %127s", username, keystr);
            if (n != 2) {
                const char *err = "ERROR invalid command format";
                write_frame(sockfd, (const unsigned char *)err, strlen(err));
                continue;
            }

            size_t keylen = strlen(keystr);
            unsigned char keybytes[MAX_KEY];
            memcpy(keybytes, keystr, keylen); /* key used verbatim as bytes */

            pthread_mutex_lock(&clients_mutex);
            int existing = find_client_locked(username);
            if (existing != -1) {
                pthread_mutex_unlock(&clients_mutex);
                char resp[MAX_LINE];
                snprintf(resp, sizeof(resp), "ERROR username %s already taken", username);
                unsigned char cipher[MAX_LINE];
                xor_crypt((unsigned char *)resp, strlen(resp), keybytes, keylen, cipher);
                write_frame(sockfd, cipher, strlen(resp));
                continue;
            }

            /* Find a free slot */
            int slot = -1;
            for (int i = 0; i < MAX_CLIENTS; i++) {
                if (!clients[i].active) { slot = i; break; }
            }
            if (slot == -1) {
                pthread_mutex_unlock(&clients_mutex);
                const char *err = "ERROR server full, try again later";
                unsigned char cipher[MAX_LINE];
                xor_crypt((unsigned char *)err, strlen(err), keybytes, keylen, cipher);
                write_frame(sockfd, cipher, strlen(err));
                continue;
            }

            clients[slot].active = 1;
            clients[slot].sockfd = sockfd;
            strncpy(clients[slot].username, username, MAX_USERNAME - 1);
            clients[slot].keylen = keylen;
            memcpy(clients[slot].key, keybytes, keylen);
            pthread_mutex_unlock(&clients_mutex);

            registered = 1;
            my_slot = slot;
            my_keylen = keylen;
            memcpy(my_key, keybytes, keylen);
            strncpy(my_username, username, MAX_USERNAME - 1);

            char resp[MAX_LINE];
            snprintf(resp, sizeof(resp), "REGISTERED %s", username);
            send_encrypted_str_to_slot(slot, sockfd, my_key, my_keylen, resp);

            printf("[+] %s registered (slot %d)\n", username, slot);
            continue;
        }

        /* ---- Registered phase: frame is ciphertext, decrypt with our
         * own key first. ---- */
        unsigned char *plain = malloc(frame_len ? frame_len : 1);
        if (!plain) { free(frame); break; }
        xor_crypt(frame, frame_len, my_key, my_keylen, plain);
        free(frame);

        if (starts_with(plain, frame_len, "SEND ")) {
            /* Well-formed wire syntax: "SEND TO <target> <message...>"
             * (the client only omits "TO " when forwarding something that
             * didn't match its own local grammar -- e.g. a user typo like
             * "SEND monk Hello" -- specifically so the server can exercise
             * its malformed-input handling on it, per the assignment's
             * testing requirements.) */
            if (!starts_with(plain, frame_len, "SEND TO ")) {
                send_encrypted_str_to_slot(my_slot, sockfd, my_key, my_keylen,
                                            "ERROR invalid command format");
                free(plain);
                continue;
            }
            size_t off = 8; /* strlen("SEND TO ") */
            /* target username ends at next space */
            size_t tstart = off;
            size_t tend = tstart;
            while (tend < frame_len && plain[tend] != ' ') tend++;
            if (tend >= frame_len || tend == tstart || (tend - tstart) >= MAX_USERNAME) {
                send_encrypted_str_to_slot(my_slot, sockfd, my_key, my_keylen,
                                            "ERROR invalid command format");
                free(plain);
                continue;
            }
            char target[MAX_USERNAME];
            memcpy(target, plain + tstart, tend - tstart);
            target[tend - tstart] = '\0';

            size_t mstart = tend + 1; /* skip the space */
            size_t mlen = (mstart <= frame_len) ? frame_len - mstart : 0;

            pthread_mutex_lock(&clients_mutex);
            int tidx = find_client_locked(target);
            if (tidx == -1) {
                pthread_mutex_unlock(&clients_mutex);
                char resp[MAX_LINE];
                snprintf(resp, sizeof(resp), "ERROR %s is not online", target);
                send_encrypted_str_to_slot(my_slot, sockfd, my_key, my_keylen, resp);
                free(plain);
                continue;
            }
            int target_sock = clients[tidx].sockfd;
            unsigned char tkey[MAX_KEY];
            size_t tkeylen = clients[tidx].keylen;
            memcpy(tkey, clients[tidx].key, tkeylen);
            pthread_mutex_unlock(&clients_mutex);

            /* Build "FROM <sender>: <message>" -- server briefly holds
             * the plaintext here while re-encrypting for the recipient
             * (hop-by-hop, not end-to-end; see README). */
            unsigned char *out = malloc(MAX_USERNAME + 8 + mlen);
            int hdr_len = snprintf((char *)out, MAX_USERNAME + 8, "FROM %s: ", my_username);
            memcpy(out + hdr_len, plain + mstart, mlen);
            send_encrypted_to_slot(tidx, target_sock, tkey, tkeylen, out, (size_t)hdr_len + mlen);
            free(out);
            free(plain);
            continue;
        }

        if (starts_with(plain, frame_len, "SENDFILE ")) {
            /* Wire syntax (matches the assignment's framing example):
             * "SENDFILE TO <target> <filename> <filelen>\n<filelen bytes>" */
            if (!starts_with(plain, frame_len, "SENDFILE TO ")) {
                send_encrypted_str_to_slot(my_slot, sockfd, my_key, my_keylen,
                                            "ERROR invalid command format");
                free(plain);
                continue;
            }
            unsigned char *nl = memchr(plain, '\n', frame_len);
            if (!nl) {
                send_encrypted_str_to_slot(my_slot, sockfd, my_key, my_keylen,
                                            "ERROR invalid command format");
                free(plain);
                continue;
            }
            size_t header_len = (size_t)(nl - plain);
            char header[MAX_LINE];
            size_t hcopy = header_len < sizeof(header) - 1 ? header_len : sizeof(header) - 1;
            memcpy(header, plain, hcopy);
            header[hcopy] = '\0';

            char target[MAX_USERNAME];
            char filename[256];
            long filelen = -1;
            int n = sscanf(header, "SENDFILE TO %63s %255s %ld", target, filename, &filelen);
            size_t body_avail = frame_len - header_len - 1; /* bytes after the '\n' */

            if (n != 3 || filelen < 0 || (size_t)filelen != body_avail || filelen > MAX_FILE_SIZE) {
                send_encrypted_str_to_slot(my_slot, sockfd, my_key, my_keylen,
                                            filelen > MAX_FILE_SIZE
                                                ? "ERROR file too large (max 1MB)"
                                                : "ERROR invalid command format");
                free(plain);
                continue;
            }

            pthread_mutex_lock(&clients_mutex);
            int tidx = find_client_locked(target);
            if (tidx == -1) {
                pthread_mutex_unlock(&clients_mutex);
                char resp[MAX_LINE];
                snprintf(resp, sizeof(resp), "ERROR %s is not online", target);
                send_encrypted_str_to_slot(my_slot, sockfd, my_key, my_keylen, resp);
                free(plain);
                continue;
            }
            int target_sock = clients[tidx].sockfd;
            unsigned char tkey[MAX_KEY];
            size_t tkeylen = clients[tidx].keylen;
            memcpy(tkey, clients[tidx].key, tkeylen);
            pthread_mutex_unlock(&clients_mutex);

            unsigned char *out = malloc(MAX_USERNAME + 320 + (size_t)filelen);
            int hdr_len = snprintf((char *)out, MAX_USERNAME + 320, "RECVFILE %s %s %ld\n",
                                    my_username, filename, filelen);
            memcpy(out + hdr_len, plain + header_len + 1, (size_t)filelen);
            send_encrypted_to_slot(tidx, target_sock, tkey, tkeylen, out,
                                    (size_t)hdr_len + (size_t)filelen);
            free(out);
            free(plain);
            printf("[>] %s sent file '%s' (%ld bytes) to %s\n", my_username, filename, filelen, target);
            continue;
        }

        if (starts_with(plain, frame_len, "QUIT") &&
            (frame_len == 4 || plain[4] == ' ' || plain[4] == '\0')) {
            char resp[MAX_LINE];
            snprintf(resp, sizeof(resp), "GOODBYE %s", my_username);
            send_encrypted_str_to_slot(my_slot, sockfd, my_key, my_keylen, resp);
            free(plain);
            break; /* fall through to cleanup below */
        }

        if (starts_with(plain, frame_len, "LIST") &&
            (frame_len == 4 || plain[4] == ' ' || plain[4] == '\0')) {
            char resp[MAX_LINE];
            size_t off = (size_t)snprintf(resp, sizeof(resp), "ONLINE ");
            pthread_mutex_lock(&clients_mutex);
            int first = 1;
            for (int i = 0; i < MAX_CLIENTS && off < sizeof(resp) - 1; i++) {
                if (!clients[i].active) continue;
                off += (size_t)snprintf(resp + off, sizeof(resp) - off, "%s%s",
                                         first ? "" : ", ", clients[i].username);
                first = 0;
            }
            pthread_mutex_unlock(&clients_mutex);
            send_encrypted_str_to_slot(my_slot, sockfd, my_key, my_keylen, resp);
            free(plain);
            continue;
        }

        /* Anything else: unknown command. Server keeps running. */
        send_encrypted_str_to_slot(my_slot, sockfd, my_key, my_keylen, "ERROR unknown command");
        free(plain);
    }

    /* ---- Cleanup: remove from table (if registered) and close socket,
     * without disturbing any other connected client. ---- */
    if (registered && my_slot != -1) {
        pthread_mutex_lock(&clients_mutex);
        clients[my_slot].active = 0;
        pthread_mutex_unlock(&clients_mutex);
        printf("[-] %s disconnected\n", my_username);
    }
    close(sockfd);
    return NULL;
}

/* ---------------------------------------------------------------------
 * main
 * --------------------------------------------------------------------- */

int main(int argc, char *argv[]) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <port>\n", argv[0]);
        return 1;
    }
    int port = atoi(argv[1]);
    if (port <= 0 || port > 65535) {
        fprintf(stderr, "Invalid port: %s\n", argv[1]);
        return 1;
    }

    /* Ignore SIGPIPE: a write to a socket the peer already closed should
     * return -1/EPIPE, not kill the whole server process. */
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IOLBF, 0); /* line-buffer so demo logs show live */

    for (int i = 0; i < MAX_CLIENTS; i++) {
        pthread_mutex_init(&send_mutex[i], NULL);
    }

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) { perror("socket"); return 1; }

    int opt = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons((uint16_t)port);

    if (bind(listen_fd, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        perror("bind");
        return 1;
    }
    if (listen(listen_fd, 32) < 0) {
        perror("listen");
        return 1;
    }

    printf("Secure chat server listening on port %d...\n", port);

    for (;;) {
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);
        int client_fd = accept(listen_fd, (struct sockaddr *)&client_addr, &client_len);
        if (client_fd < 0) {
            if (errno == EINTR) continue;
            perror("accept");
            continue; /* keep serving other clients */
        }

        ThreadArg *arg = malloc(sizeof(ThreadArg));
        arg->sockfd = client_fd;
        arg->addr = client_addr;

        pthread_t tid;
        if (pthread_create(&tid, NULL, handle_client, arg) != 0) {
            perror("pthread_create");
            close(client_fd);
            free(arg);
            continue;
        }
        pthread_detach(tid);
    }

    close(listen_fd);
    return 0;
}
