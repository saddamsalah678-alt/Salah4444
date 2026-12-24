/*
 * dng_parser.c — local test bench for the polyglot container.
 *
 *   dng_parser check <file>   safe walk: parses the TIFF IFD, then walks every
 *                             OpcodeList tag (51009/51010/51011) validating
 *                             count and param sizes, prints stats.
 *   dng_parser vuln  <file>   INTENTIONALLY VULNERABLE decoder used to show
 *                             what a naive opcode-list handler does with a
 *                             hostile file: it trusts the opcode `count` and
 *                             the per-opcode `byteCount` and copies the param
 *                             block into a fixed 32-byte field.
 *
 * Build with ASAN to see the overflow:
 *   cc -O0 -g -fsanitize=address -o dng_parser dng_parser.c
 * Run:
 *   ./dng_parser check IMG-20241224-WA0000.jpg
 *   ./dng_parser vuln  IMG-20241224-WA0000.jpg      # ASAN: heap-buffer-overflow
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint16_t le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* Minimal little-endian TIFF IFD reader: find `want`, return pointer+len. */
static int tiff_find(const uint8_t *d, size_t n, uint16_t want,
                     const uint8_t **out, uint32_t *out_len)
{
    if (n < 8 || d[0] != 'I' || d[1] != 'I' || le16(d + 2) != 42) return -1;
    uint32_t ifd = le32(d + 4);
    if (ifd + 2 > n) return -1;
    uint16_t cnt = le16(d + ifd);
    size_t p = (size_t)ifd + 2;
    for (uint16_t i = 0; i < cnt; i++, p += 12) {
        if (p + 12 > n) return -1;
        uint16_t tag = le16(d + p);
        if (tag != want) continue;
        uint16_t typ = le16(d + p + 2);
        uint32_t c = le32(d + p + 4);
        uint32_t bytes = (typ == 7 || typ == 1 || typ == 2) ? c : c * 4;
        const uint8_t *v;
        if (bytes <= 4) {
            v = d + p + 8;
        } else {
            v = d + le32(d + p + 8);
        }
        if ((size_t)(v - d) + bytes > n) return -1;
        *out = v;
        *out_len = bytes;
        return 0;
    }
    return -1;
}

/* ---------------- safe walk ---------------- */
static int walk_safe(const uint8_t *blob, uint32_t len, const char *name)
{
    if (len < 4) { printf("%s: too short\n", name); return -1; }
    uint32_t count = be32(blob);
    printf("%s: count=%u, tag_len=%u\n", name, count, len);
    size_t p = 4;
    uint32_t maxsz = 0;
    for (uint32_t i = 0; i < count; i++) {
        if (p + 16 > len) { printf("  truncated at %u\n", i); return -1; }
        uint32_t id = be32(blob + p);
        uint32_t ver = be32(blob + p + 4);
        uint32_t fl = be32(blob + p + 8);
        uint32_t sz = be32(blob + p + 12);
        p += 16;
        if (sz > len - p) { printf("  opcode %u (%#x) size %u overruns\n", i, id, sz); return -1; }
        p += sz;
        if (sz > maxsz) maxsz = sz;
        if (i < 3 || i == count - 1)
            printf("  [%u] id=%#x ver=%#x flags=%u size=%u\n", i, id, ver, fl, sz);
    }
    printf("  walked=%u/%u max_param=%u %s\n", count, count, maxsz,
           p == len ? "EXACT" : "TRAILING-BYTES");
    return 0;
}

/* ---------------- intentionally vulnerable decoder ---------------- */
struct op_entry {
    uint32_t id;
    uint32_t ver;
    uint32_t flags;
    uint32_t size;
    uint8_t  params[32];   /* fixed slot — a naive parser assumes TrimBounds-sized params */
};

static int decode_vulnerable(const uint8_t *blob, uint32_t len)
{
    if (len < 4) return -1;
    uint32_t count = be32(blob);
    struct op_entry **list = calloc(count, sizeof(*list));
    if (!list) return -1;
    size_t p = 4;
    for (uint32_t i = 0; i < count; i++) {
        /* NOTE: no bounds check on `count`, no bounds check on `size` */
        struct op_entry *e = malloc(sizeof(*e));
        e->id = be32(blob + p);
        e->ver = be32(blob + p + 4);
        e->flags = be32(blob + p + 8);
        e->size = be32(blob + p + 12);
        p += 16;
        memcpy(e->params, blob + p, e->size);   /* <-- overflow: params[32] */
        p += e->size;
        list[i] = e;
    }
    printf("decoded %u opcodes, last id=%#x\n", count, list[count - 1]->id);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s check|vuln <file>\n", argv[0]);
        return 2;
    }
    FILE *f = fopen(argv[2], "rb");
    if (!f) { perror("open"); return 1; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *d = malloc((size_t)sz);
    if (fread(d, 1, (size_t)sz, f) != (size_t)sz) { perror("read"); return 1; }
    fclose(f);

    int mode_vuln = strcmp(argv[1], "vuln") == 0;
    static const uint16_t tags[3] = {51009, 51010, 51011};
    static const char *names[3] = {"OpcodeList1", "OpcodeList2", "OpcodeList3"};
    int rc = 0;
    for (int t = 0; t < 3; t++) {
        const uint8_t *blob = NULL;
        uint32_t blen = 0;
        if (tiff_find(d, (size_t)sz, tags[t], &blob, &blen) != 0) {
            printf("%s: absent\n", names[t]);
            continue;
        }
        if (mode_vuln)
            rc |= decode_vulnerable(blob, blen);   /* only first list needed */
        else
            rc |= walk_safe(blob, blen, names[t]);
        if (mode_vuln) break;
    }
    free(d);
    return rc ? 1 : 0;
}
