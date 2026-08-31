CC = gcc
CFLAGS = -Wall -Wextra -std=c11 -pthread -g
LDFLAGS = -pthread

.PHONY: all clean test

all: server client

server: server.c common.c cipher.c common.h cipher.h
	$(CC) $(CFLAGS) -o server server.c common.c cipher.c $(LDFLAGS)

client: client.c common.c cipher.c common.h cipher.h
	$(CC) $(CFLAGS) -o client client.c common.c cipher.c $(LDFLAGS)

test_cipher: test_cipher.c cipher.c cipher.h
	$(CC) $(CFLAGS) -o test_cipher test_cipher.c cipher.c

test: test_cipher
	./test_cipher

clean:
	rm -f server client test_cipher *.o received_*
