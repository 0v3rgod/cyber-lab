/*
 * portcheck: verifica se uma porta TCP está aberta.
 * Uso: ./portcheck <host> <porta>
 * Sai com 0 se aberta, 1 se fechada/filtrada, 2 em erro de uso.
 *
 * Exemplo mínimo de sockets em C para o laboratório.
 */
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "uso: %s <host> <porta>\n", argv[0]);
        return 2;
    }

    char *fim = NULL;
    long porta = strtol(argv[2], &fim, 10);
    if (fim == NULL || *fim != '\0' || porta < 1 || porta > 65535) {
        fprintf(stderr, "erro: porta inválida: %s\n", argv[2]);
        return 2;
    }

    struct addrinfo dicas = {0};
    struct addrinfo *res = NULL;
    dicas.ai_family = AF_UNSPEC;
    dicas.ai_socktype = SOCK_STREAM;

    int rc = getaddrinfo(argv[1], argv[2], &dicas, &res);
    if (rc != 0) {
        fprintf(stderr, "erro: %s\n", gai_strerror(rc));
        return 1;
    }

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) {
        perror("socket");
        freeaddrinfo(res);
        return 1;
    }

    /* No Linux, SO_SNDTIMEO também limita o tempo do connect(). */
    struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

    int aberta = connect(fd, res->ai_addr, res->ai_addrlen) == 0;
    printf("%s:%ld %s\n", argv[1], porta, aberta ? "aberta" : "fechada/filtrada");

    close(fd);
    freeaddrinfo(res);
    return aberta ? 0 : 1;
}
