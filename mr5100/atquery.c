/* atquery: send AT commands over TCP (AToTCP bridge), read responses reliably.
 * usage: atquery <ip> <port> <cmd1> [cmd2 ...]  — one connection, prints all responses. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/time.h>
#include <time.h>

int main(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "usage: atquery ip port cmd...\n"); return 1; }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons(atoi(argv[2]));
    inet_pton(AF_INET, argv[1], &a.sin_addr);
    struct timeval ct = {3, 0};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &ct, sizeof ct);
    if (connect(fd, (struct sockaddr*)&a, sizeof a) < 0) { close(fd); return 1; }
    for (int i = 3; i < argc; i++) {
        char cmd[512]; int n = snprintf(cmd, sizeof cmd, "%s\r\n", argv[i]);
        if (write(fd, cmd, n) < 0) { close(fd); return 1; }
        usleep(120000);
    }
    struct timeval rt = {1, 200000};   /* 1.2s inter-read timeout */
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rt, sizeof rt);
    char buf[4096];
    time_t start = time(NULL);
    int got = 0;
    for (;;) {
        int n = read(fd, buf, sizeof buf - 1);
        if (n > 0) { buf[n] = 0; fputs(buf, stdout); got = 1; }
        else if (n == 0) break;
        else {
            if (errno == EAGAIN || errno == EWOULDBLOCK) { if (got) break; }
            else break;
        }
        if (time(NULL) - start > 6) break;
    }
    close(fd);
    return 0;
}
