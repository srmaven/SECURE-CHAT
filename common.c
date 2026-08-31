#include "common.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>

int send_all(int sockfd, const unsigned char *data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(sockfd, data + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int recv_all(int sockfd, unsigned char *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(sockfd, buf + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

int write_frame(int sockfd, const unsigned char *data, size_t len) {
    char hdr[32];
    int hlen = snprintf(hdr, sizeof(hdr), "%zu\n", len);
    if (hlen < 0 || (size_t)hlen >= sizeof(hdr)) return -1;
    if (send_all(sockfd, (unsigned char *)hdr, (size_t)hlen) < 0) return -1;
    if (len > 0 && send_all(sockfd, data, len) < 0) return -1;
    return 0;
}

int read_frame(int sockfd, unsigned char **out, size_t *out_len) {
    char lenbuf[20];
    size_t li = 0;

    for (;;) {
        unsigned char c;
        ssize_t n = recv(sockfd, &c, 1, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        if (c == '\n') break;
        if (!isdigit(c) || li >= sizeof(lenbuf) - 1) {
            return -1;
        }
        lenbuf[li++] = (char)c;
    }

    if (li == 0) return -1;
    lenbuf[li] = '\0';

    long len = strtol(lenbuf, NULL, 10);
    if (len < 0 || len > MAX_FRAME_LEN) return -1;

    unsigned char *buf = malloc((size_t)len > 0 ? (size_t)len : 1);
    if (!buf) return -1;

    if (len > 0 && recv_all(sockfd, buf, (size_t)len) < 0) {
        free(buf);
        return -1;
    }

    *out = buf;
    *out_len = (size_t)len;
    return 0;
}
