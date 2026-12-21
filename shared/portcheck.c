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

    /* Tenta todos os endereços resolvidos (ex.: ::1 antes de 127.0.0.1). */
    int aberta = 0;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) {
            continue;
        }
        /* No Linux, SO_SNDTIMEO também limita o tempo do connect(). */
        struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            aberta = 1;
            close(fd);
            break;
        }
        close(fd);
    }

    printf("%s:%ld %s\n", argv[1], porta, aberta ? "aberta" : "fechada/filtrada");
    freeaddrinfo(res);
    return aberta ? 0 : 1;
}
