/*
 * server.c
 * ---------------------------------------------------------------------
 * Project B: TCP Chunking Laboratory - Ubuntu (Linux) server
 *
 * Usage:
 *   ./server <output-dir> <auth-token> [port] [max-file-size-bytes]
 *
 * Security/safety measures implemented (lab-grade, documented limits
 * noted in the lab guide — this is NOT hardened for production use):
 *   - Receiver-side authentication: the client must present a token
 *     that exactly matches the one the server was started with. The
 *     comparison is constant-time-ish (full-length compare) to avoid
 *     trivial early-exit timing leaks in a teaching example.
 *   - File-size limit: the server rejects any declared file_size
 *     larger than max-file-size-bytes (default DEFAULT_MAX_FILE_SIZE).
 *   - Safe output path: the client-supplied name is reduced to a
 *     basename (no '/', no "..", no leading '.'), then written only
 *     inside the server-controlled output directory. The server never
 *     honors a path from the client.
 *   - Integrity verification: the server recomputes SHA-256 over the
 *     reassembled bytes and compares it to the digest sent by the
 *     client, reporting INTEGRITY_OK or INTEGRITY_FAILED.
 *
 * This server handles ONE client connection at a time (simple
 * iterative accept loop), which is intentional for a teaching lab:
 * it keeps the reassembly logic easy to read in a packet capture.
 *
 * Build (gcc on Ubuntu), from the project_b_tcp directory:
 *   gcc -O2 -Wall -Wextra -Icommon -o server linux_server/server.c \
 *       common/sha256.c
 * ---------------------------------------------------------------------
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "protocol.h"
#include "sha256.h"

static volatile int g_running = 1;

/* --- helpers --- */

static int recv_all(int fd, unsigned char *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n == 0) return -1;         /* peer closed */
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        got += (size_t)n;
    }
    return 0;
}

static int send_all(int fd, const unsigned char *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static void send_status(int fd, unsigned char status)
{
    send_all(fd, &status, 1);
}

/* Constant-length comparison to avoid an obvious early-exit timing
 * side channel in this teaching example. Not a substitute for a real
 * MAC/HMAC-based scheme in production code. */
static int tokens_equal(const char *a, size_t alen, const char *b, size_t blen)
{
    if (alen != blen) return 0;
    unsigned char diff = 0;
    for (size_t i = 0; i < alen; i++) diff |= (unsigned char)(a[i] ^ b[i]);
    return diff == 0;
}

/* Reduce a client-supplied name to a safe basename: strip any
 * directory components, reject empty/"."/".." and anything that is
 * still not a plain file name after stripping. The server NEVER uses
 * a path supplied by the client directly. */
static int sanitize_filename(const char *in, size_t in_len, char *out, size_t out_cap)
{
    if (in_len == 0 || in_len >= out_cap) return -1;

    /* Find last path separator of either style, keep only what follows. */
    size_t start = 0;
    for (size_t i = 0; i < in_len; i++) {
        if (in[i] == '/' || in[i] == '\\') start = i + 1;
    }
    size_t len = in_len - start;
    if (len == 0 || len >= out_cap) return -1;

    memcpy(out, in + start, len);
    out[len] = '\0';

    if (strcmp(out, ".") == 0 || strcmp(out, "..") == 0) return -1;
    if (out[0] == '.') return -1;   /* reject hidden/dotfiles for simplicity */

    /* Reject any remaining suspicious characters. */
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)out[i];
        if (c < 0x20 || c == 0x7F) return -1;
    }
    return 0;
}

static void handle_client(int client_fd, const char *out_dir,
                           const char *expected_token, uint64_t max_file_size)
{
    unsigned char fixed_part[4 + 1 + 1]; /* magic + version + token_len */
    if (recv_all(client_fd, fixed_part, sizeof(fixed_part)) != 0) {
        fprintf(stderr, "[-] Failed to read header start\n");
        return;
    }
    if (memcmp(fixed_part, PROTO_MAGIC, PROTO_MAGIC_LEN) != 0) {
        fprintf(stderr, "[-] Bad magic\n");
        send_status(client_fd, STATUS_BAD_HEADER);
        return;
    }
    unsigned char version = fixed_part[4];
    unsigned char token_len = fixed_part[5];
    if (version != PROTO_VERSION || token_len > MAX_TOKEN_LEN) {
        fprintf(stderr, "[-] Bad version/token_len\n");
        send_status(client_fd, STATUS_BAD_HEADER);
        return;
    }

    char token[MAX_TOKEN_LEN + 1];
    if (token_len > 0 && recv_all(client_fd, (unsigned char *)token, token_len) != 0) {
        fprintf(stderr, "[-] Failed reading token\n");
        return;
    }
    token[token_len] = '\0';

    /* An empty expected_token means the server was started with no
     * auth token (lab mode): accept any client regardless of what
     * token, if any, it sent. Otherwise the client's token must match
     * exactly. */
    if (expected_token[0] != '\0' &&
        !tokens_equal(token, token_len, expected_token, strlen(expected_token))) {
        fprintf(stderr, "[-] Authentication failed\n");
        send_status(client_fd, STATUS_AUTH_FAILED);
        return;
    }

    unsigned char name_len_buf[2];
    if (recv_all(client_fd, name_len_buf, 2) != 0) { fprintf(stderr, "[-] name_len read failed\n"); return; }
    uint16_t name_len = get_u16(name_len_buf);
    if (name_len == 0 || name_len > MAX_NAME_LEN) {
        send_status(client_fd, STATUS_BAD_HEADER);
        return;
    }

    char raw_name[MAX_NAME_LEN + 1];
    if (recv_all(client_fd, (unsigned char *)raw_name, name_len) != 0) {
        fprintf(stderr, "[-] name read failed\n");
        return;
    }
    raw_name[name_len] = '\0';

    char safe_name[MAX_NAME_LEN + 1];
    if (sanitize_filename(raw_name, name_len, safe_name, sizeof(safe_name)) != 0) {
        fprintf(stderr, "[-] Unsafe file name rejected: %s\n", raw_name);
        send_status(client_fd, STATUS_BAD_HEADER);
        return;
    }

    unsigned char size_buf[8];
    if (recv_all(client_fd, size_buf, 8) != 0) { fprintf(stderr, "[-] size read failed\n"); return; }
    uint64_t file_size = get_u64(size_buf);

    unsigned char expected_digest[SHA256_DIGEST_LEN];
    if (recv_all(client_fd, expected_digest, SHA256_DIGEST_LEN) != 0) {
        fprintf(stderr, "[-] digest read failed\n");
        return;
    }

    printf("[*] Incoming file '%s', %llu bytes\n", safe_name, (unsigned long long)file_size);

    if (file_size > max_file_size) {
        fprintf(stderr, "[-] File too large (%llu > %llu)\n",
                (unsigned long long)file_size, (unsigned long long)max_file_size);
        send_status(client_fd, STATUS_FILE_TOO_LARGE);
        return;
    }

    /* Build the final output path strictly inside out_dir. */
    char out_path[1024];
    int written = snprintf(out_path, sizeof(out_path), "%s/%s", out_dir, safe_name);
    if (written < 0 || (size_t)written >= sizeof(out_path)) {
        send_status(client_fd, STATUS_SERVER_ERROR);
        return;
    }

    /* O_EXCL avoids silently following/overwriting a symlink or
     * pre-existing file placed by another actor; O_NOFOLLOW blocks
     * symlink traversal at the final component. */
    int out_fd = open(out_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (out_fd < 0) {
        fprintf(stderr, "[-] open('%s') failed: %s\n", out_path, strerror(errno));
        send_status(client_fd, STATUS_SERVER_ERROR);
        return;
    }

    /* Header accepted: tell the client it's clear to stream the file. */
    send_status(client_fd, STATUS_OK);

    SHA256_CTX ctx;
    sha256_init(&ctx);

    unsigned char buf[CHUNK_SIZE];
    uint64_t remaining = file_size;
    int io_error = 0;
    while (remaining > 0) {
        size_t want = (remaining < sizeof(buf)) ? (size_t)remaining : sizeof(buf);
        if (recv_all(client_fd, buf, want) != 0) {
            fprintf(stderr, "[-] connection lost mid-transfer\n");
            io_error = 1;
            break;
        }
        ssize_t w = write(out_fd, buf, want);
        if (w < 0 || (size_t)w != want) {
            fprintf(stderr, "[-] write() failed: %s\n", strerror(errno));
            io_error = 1;
            break;
        }
        sha256_update(&ctx, buf, want);
        remaining -= want;
        printf("\r[*] Received %llu / %llu bytes",
               (unsigned long long)(file_size - remaining),
               (unsigned long long)file_size);
        fflush(stdout);
    }
    printf("\n");
    close(out_fd);

    if (io_error) {
        send_status(client_fd, STATUS_IO_ERROR);
        unlink(out_path); /* don't leave a half-written file around */
        return;
    }

    unsigned char actual_digest[SHA256_DIGEST_LEN];
    sha256_final(&ctx, actual_digest);

    char expected_hex[65], actual_hex[65];
    sha256_to_hex(expected_digest, expected_hex);
    sha256_to_hex(actual_digest, actual_hex);
    printf("[*] Expected SHA-256: %s\n", expected_hex);
    printf("[*] Actual   SHA-256: %s\n", actual_hex);

    if (memcmp(expected_digest, actual_digest, SHA256_DIGEST_LEN) == 0) {
        printf("[+] Integrity verified OK -> %s\n", out_path);
        send_status(client_fd, STATUS_INTEGRITY_OK);
    } else {
        fprintf(stderr, "[-] Integrity check FAILED, removing file\n");
        unlink(out_path);
        send_status(client_fd, STATUS_INTEGRITY_FAILED);
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr,
            "Usage: %s <output-dir> [auth-token] [port] [max-file-size-bytes]\n"
            "  auth-token : shared lab token clients must send. Omit it, or\n"
            "               pass \"\", to run with no authentication at all\n"
            "               (any client is accepted).\n",
            argv[0]);
        return 1;
    }
    const char *out_dir = argv[1];
    const char *expected_token = (argc >= 3) ? argv[2] : "";
    int port = (argc >= 4) ? atoi(argv[3]) : DEFAULT_PORT;
    uint64_t max_file_size = (argc >= 5) ? strtoull(argv[4], NULL, 10) : DEFAULT_MAX_FILE_SIZE;

    if (expected_token[0] == '\0') {
        printf("[!] No auth token configured - server will accept ANY client (lab mode only)\n");
    }

    if (strlen(expected_token) > MAX_TOKEN_LEN) {
        fprintf(stderr, "Error: token too long (max %d)\n", MAX_TOKEN_LEN);
        return 1;
    }

    struct stat st;
    if (stat(out_dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "Error: output directory '%s' does not exist\n", out_dir);
        return 1;
    }

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) { perror("socket"); return 1; }

    int opt = 1;
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons((uint16_t)port);

    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); close(listen_fd); return 1;
    }
    if (listen(listen_fd, 4) < 0) {
        perror("listen"); close(listen_fd); return 1;
    }

    printf("TCP Chunking Lab server listening on 0.0.0.0:%d\n", port);
    printf("Output directory : %s\n", out_dir);
    printf("Max file size    : %llu bytes\n", (unsigned long long)max_file_size);

    while (g_running) {
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);
        int client_fd = accept(listen_fd, (struct sockaddr *)&client_addr, &client_len);
        if (client_fd < 0) {
            if (errno == EINTR) continue;
            perror("accept");
            continue;
        }
        char ip_text[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &client_addr.sin_addr, ip_text, sizeof(ip_text));
        printf("[*] Connection from %s:%d\n", ip_text, ntohs(client_addr.sin_port));

        handle_client(client_fd, out_dir, expected_token, max_file_size);
        close(client_fd);
    }

    close(listen_fd);
    return 0;
}
