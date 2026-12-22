/*
 * client.c
 * ---------------------------------------------------------------------
 * Project B: TCP Chunking Laboratory - Windows client
 *
 * Usage:
 *   file.exe <server-ip> <file-path> [auth-token]
 *
 * If [auth-token] is omitted, the token is read from the environment
 * variable FCLAB_TOKEN. The client:
 *   1. Opens the file in binary mode, computes its size and SHA-256.
 *   2. Connects to the server over TCP.
 *   3. Sends a fixed-format header (magic, version, auth token,
 *      file name, file size, SHA-256 digest).
 *   4. Reads the server's header-accept status byte.
 *   5. Streams the file contents in application-level chunks of at
 *      most 1472 bytes each (CHUNK_SIZE), printing progress.
 *   6. Reads the server's final integrity-check status byte.
 *
 * Build (MinGW-w64), from the project_b_tcp directory:
 *   gcc -O2 -Wall -Wextra -Icommon -o file.exe windows_client/client.c ^
 *       common/sha256.c -lws2_32
 * ---------------------------------------------------------------------
 */

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "protocol.h"
#include "sha256.h"

#pragma comment(lib, "ws2_32.lib")

static void die(const char *msg)
{
    fprintf(stderr, "Fatal: %s (WSA error %d)\n", msg, WSAGetLastError());
    WSACleanup();
    exit(1);
}

/* Send exactly len bytes, looping over partial sends. send() can
 * return having written fewer bytes than requested. */
static int send_all(SOCKET s, const unsigned char *buf, int len)
{
    int sent = 0;
    while (sent < len) {
        int n = send(s, (const char *)buf + sent, len - sent, 0);
        if (n == SOCKET_ERROR) return -1;
        sent += n;
    }
    return 0;
}

static int recv_all(SOCKET s, unsigned char *buf, int len)
{
    int got = 0;
    while (got < len) {
        int n = recv(s, (char *)buf + got, len - got, 0);
        if (n <= 0) return -1;
        got += n;
    }
    return 0;
}

/* Extract just the file name (no directory components) from a path,
 * so only a basename ever goes on the wire. */
static const char *basename_of(const char *path)
{
    const char *slash1 = strrchr(path, '\\');
    const char *slash2 = strrchr(path, '/');
    const char *last = path;
    if (slash1 && slash1 + 1 > last) last = slash1 + 1;
    if (slash2 && slash2 + 1 > last) last = slash2 + 1;
    return last;
}

static const char *status_name(unsigned char s)
{
    switch (s) {
        case STATUS_OK: return "OK";
        case STATUS_AUTH_FAILED: return "AUTH_FAILED";
        case STATUS_FILE_TOO_LARGE: return "FILE_TOO_LARGE";
        case STATUS_BAD_HEADER: return "BAD_HEADER";
        case STATUS_SERVER_ERROR: return "SERVER_ERROR";
        case STATUS_INTEGRITY_OK: return "INTEGRITY_OK";
        case STATUS_INTEGRITY_FAILED: return "INTEGRITY_FAILED";
        case STATUS_IO_ERROR: return "IO_ERROR";
        default: return "UNKNOWN";
    }
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <server-ip> <file-path> [auth-token]\n", argv[0]);
        fprintf(stderr, "       (token may also come from env var FCLAB_TOKEN)\n");
        return 1;
    }
    const char *server_ip = argv[1];
    const char *file_path = argv[2];
    const char *token = (argc >= 4) ? argv[3] : getenv("FCLAB_TOKEN");
    if (!token) token = ""; /* server may be configured to accept empty token in lab mode */
    if (token[0] == '\0') {
        printf("No auth token given - connecting without one (server must be in no-auth lab mode)\n");
    }

    size_t token_len = strlen(token);
    if (token_len > MAX_TOKEN_LEN) {
        fprintf(stderr, "Error: token too long (max %d)\n", MAX_TOKEN_LEN);
        return 1;
    }

    const char *name = basename_of(file_path);
    size_t name_len = strlen(name);
    if (name_len == 0 || name_len > MAX_NAME_LEN) {
        fprintf(stderr, "Error: invalid file name length\n");
        return 1;
    }

    /* --- Open file, get size --- */
    FILE *fp = fopen(file_path, "rb");
    if (!fp) {
        fprintf(stderr, "Error: cannot open '%s'\n", file_path);
        return 1;
    }
    if (_fseeki64(fp, 0, SEEK_END) != 0) { fclose(fp); fprintf(stderr, "seek error\n"); return 1; }
    long long file_size_ll = _ftelli64(fp);
    if (file_size_ll < 0) { fclose(fp); fprintf(stderr, "tell error\n"); return 1; }
    rewind(fp);
    uint64_t file_size = (uint64_t)file_size_ll;

    printf("File: %s (%llu bytes)\n", name, (unsigned long long)file_size);

    /* --- Compute SHA-256 over the whole file up front --- */
    SHA256_CTX sha_ctx;
    sha256_init(&sha_ctx);
    unsigned char read_buf[CHUNK_SIZE];
    size_t n;
    printf("Hashing file...\n");
    while ((n = fread(read_buf, 1, sizeof(read_buf), fp)) > 0) {
        sha256_update(&sha_ctx, read_buf, n);
    }
    unsigned char digest[SHA256_DIGEST_LEN];
    sha256_final(&sha_ctx, digest);
    char digest_hex[65];
    sha256_to_hex(digest, digest_hex);
    printf("SHA-256: %s\n", digest_hex);
    rewind(fp);

    /* --- Winsock init --- */
    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        fclose(fp);
        return 1;
    }

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET) { fclose(fp); die("socket() failed"); }

    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(DEFAULT_PORT);
    if (InetPtonA(AF_INET, server_ip, &server_addr.sin_addr) != 1) {
        fprintf(stderr, "Error: invalid server IP '%s'\n", server_ip);
        closesocket(sock); WSACleanup(); fclose(fp);
        return 1;
    }

    printf("Connecting to %s:%d...\n", server_ip, DEFAULT_PORT);
    if (connect(sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) == SOCKET_ERROR) {
        closesocket(sock); fclose(fp); die("connect() failed");
    }
    printf("Connected.\n");

    /* --- Build and send header --- */
    unsigned char header[4 + 1 + 1 + MAX_TOKEN_LEN + 2 + MAX_NAME_LEN + 8 + SHA256_DIGEST_LEN];
    size_t off = 0;
    memcpy(header + off, PROTO_MAGIC, PROTO_MAGIC_LEN); off += PROTO_MAGIC_LEN;
    header[off++] = PROTO_VERSION;
    header[off++] = (unsigned char)token_len;
    memcpy(header + off, token, token_len); off += token_len;
    put_u16(header + off, (uint16_t)name_len); off += 2;
    memcpy(header + off, name, name_len); off += name_len;
    put_u64(header + off, file_size); off += 8;
    memcpy(header + off, digest, SHA256_DIGEST_LEN); off += SHA256_DIGEST_LEN;

    if (send_all(sock, header, (int)off) != 0) {
        closesocket(sock); fclose(fp); die("failed to send header");
    }

    /* --- Wait for header-accept status --- */
    unsigned char status;
    if (recv_all(sock, &status, 1) != 0) {
        closesocket(sock); fclose(fp); die("failed to receive header status");
    }
    printf("Server header status: %s\n", status_name(status));
    if (status != STATUS_OK) {
        fprintf(stderr, "Server rejected the transfer. Aborting.\n");
        closesocket(sock); WSACleanup(); fclose(fp);
        return 1;
    }

    /* --- Stream file in CHUNK_SIZE chunks --- */
    uint64_t sent_total = 0;
    while ((n = fread(read_buf, 1, sizeof(read_buf), fp)) > 0) {
        if (send_all(sock, read_buf, (int)n) != 0) {
            closesocket(sock); fclose(fp); die("send failed mid-transfer");
        }
        sent_total += n;
        double pct = file_size ? (100.0 * sent_total / file_size) : 100.0;
        printf("\rProgress: %llu / %llu bytes (%.1f%%)",
               (unsigned long long)sent_total, (unsigned long long)file_size, pct);
        fflush(stdout);
    }
    printf("\n");
    fclose(fp);

    /* --- Wait for final integrity status --- */
    if (recv_all(sock, &status, 1) != 0) {
        closesocket(sock); die("failed to receive final status");
    }
    printf("Server final status: %s\n", status_name(status));

    closesocket(sock);
    WSACleanup();

    return (status == STATUS_INTEGRITY_OK) ? 0 : 1;
}
