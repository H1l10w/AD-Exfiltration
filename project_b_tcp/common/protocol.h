/*
 * protocol.h
 * ---------------------------------------------------------------------
 * Shared, platform-independent wire format for Project B
 * (TCP Chunking Laboratory). Included by both the Windows client and
 * the Ubuntu server. Contains no sockets code, so it compiles on
 * either platform.
 *
 * Wire format (all multi-byte integers are big-endian / network order):
 *
 *   [4 bytes]  magic            "FCLB"
 *   [1 byte]   version          PROTO_VERSION
 *   [1 byte]   token_len        length of auth token, 0..MAX_TOKEN_LEN
 *   [N bytes]  token            shared-secret auth token (plain bytes)
 *   [2 bytes]  name_len         length of file name, 0..MAX_NAME_LEN
 *   [N bytes]  name             file name (basename only, no path)
 *   [8 bytes]  file_size        total file size in bytes (uint64)
 *   [32 bytes] sha256           SHA-256 digest of the whole file
 *   -- after the header, exactly file_size bytes of raw file data
 *      follow, split by the sender into chunks of at most
 *      CHUNK_SIZE (1472) bytes each. Chunking is an application-level
 *      convention only: TCP is a byte stream and does not preserve
 *      these boundaries. --
 *
 * The server replies with a single status byte after validating the
 * header (auth + size limit), and a second status byte after it has
 * reassembled the file and verified the digest.
 * ---------------------------------------------------------------------
 */

#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <stdint.h>

#define PROTO_MAGIC        "FCLB"
#define PROTO_MAGIC_LEN     4
#define PROTO_VERSION       1

/* 1472 = 1500 (typical Ethernet MTU) - 20 (IPv4 header) - 8 (none for
 * TCP; kept for symmetry with the ICMP lab's MTU-derived constant).
 * This is an APPLICATION buffer size choice, not a TCP segment size:
 * the OS/TCP stack performs its own segmentation independent of how
 * large the chunks we write() are. See the lab notes for details. */
#define CHUNK_SIZE          1472

#define MAX_TOKEN_LEN       64
#define MAX_NAME_LEN        255
#define SHA256_DIGEST_LEN   32

#define DEFAULT_PORT        5050
#define DEFAULT_MAX_FILE_SIZE  (100ULL * 1024 * 1024) /* 100 MiB lab cap */

/* Status codes returned by the server after the header handshake. */
#define STATUS_OK                 0x00
#define STATUS_AUTH_FAILED        0x01
#define STATUS_FILE_TOO_LARGE     0x02
#define STATUS_BAD_HEADER         0x03
#define STATUS_SERVER_ERROR       0x04

/* Status codes returned by the server after reassembly. */
#define STATUS_INTEGRITY_OK       0x10
#define STATUS_INTEGRITY_FAILED   0x11
#define STATUS_IO_ERROR           0x12

/* --- portable big-endian helpers (no dependency on OS htons/htonl) --- */

static inline void put_u16(unsigned char *buf, uint16_t v)
{
    buf[0] = (unsigned char)((v >> 8) & 0xFF);
    buf[1] = (unsigned char)(v & 0xFF);
}
static inline uint16_t get_u16(const unsigned char *buf)
{
    return (uint16_t)((buf[0] << 8) | buf[1]);
}
static inline void put_u64(unsigned char *buf, uint64_t v)
{
    for (int i = 0; i < 8; i++) {
        buf[i] = (unsigned char)((v >> (8 * (7 - i))) & 0xFF);
    }
}
static inline uint64_t get_u64(const unsigned char *buf)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v = (v << 8) | buf[i];
    }
    return v;
}

#endif /* PROTOCOL_H */
