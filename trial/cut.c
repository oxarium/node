// How much of today's dump yesterday's has not, by the length of the blocks. cut <yesterday> <today>
#include <fcntl.h>
#include <openssl/sha.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <zstd.h>

static uint64_t gear[256];

static uint64_t next(uint64_t *s) {
    uint64_t z = (*s += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

// Where the block that begins here ends. Before the mean two bits more have to be zero, after it two fewer.
static size_t cut(const uint8_t *p, size_t n, int bits) {
    size_t mean = (size_t)1 << bits, min = mean / 4, max = mean * 4;
    if (n <= min) return n;
    if (n > max) n = max;
    uint64_t hard = ~0ull << (64 - bits - 2), soft = ~0ull << (64 - bits + 2), h = 0;
    size_t i = min, middle = n < mean ? n : mean;
    for (; i < middle; i++) { h = (h << 1) + gear[p[i]]; if (!(h & hard)) return i + 1; }
    for (; i < n; i++) { h = (h << 1) + gear[p[i]]; if (!(h & soft)) return i + 1; }
    return n;
}

struct set { uint64_t *slots; size_t mask; };
static int add(struct set *s, uint64_t key) {
    size_t i = key & s->mask;
    for (; s->slots[i]; i = (i + 1) & s->mask) if (s->slots[i] == key) return 0;
    s->slots[i] = key;
    return 1;
}

static const uint8_t *map(const char *path, size_t *n) {
    int f = open(path, O_RDONLY);
    struct stat st;
    if (f < 0 || fstat(f, &st)) { perror(path); exit(1); }
    *n = st.st_size;
    return mmap(NULL, *n, PROT_READ, MAP_PRIVATE | MAP_POPULATE, f, 0);
}

int main(int argc, char **argv) {
    size_t a_len, b_len;
    const uint8_t *a = map(argv[1], &a_len), *b = map(argv[2], &b_len);
    uint64_t seed = argc;
    for (int i = 0; i < 256; i++) gear[i] = next(&seed);
    uint8_t *out = malloc(ZSTD_compressBound(8 << 20));
    ZSTD_CCtx *z = ZSTD_createCCtx();
    printf("dump of today: %.1f MiB\n%-14s %10s %12s %14s %14s %10s\n", b_len / 1048576.0, "blocks", "number", "new blocks", "new MiB", "sent MiB", "list MiB");
    for (int fixed = 0; fixed < 2; fixed++)
        for (int bits = 13; bits <= 19; bits++) {
            struct set s = {calloc((size_t)1 << 22, 8), ((size_t)1 << 22) - 1};
            size_t many = 0, new = 0, raw = 0, sent = 0;
            struct timespec t0, t1;
            clock_gettime(CLOCK_MONOTONIC, &t0);
            for (int day = 0; day < 2; day++) {
                const uint8_t *p = day ? b : a;
                size_t left = day ? b_len : a_len;
                while (left) {
                    size_t n = fixed ? (left < ((size_t)1 << bits) ? left : (size_t)1 << bits) : cut(p, left, bits);
                    uint8_t h[32];
                    SHA256(p, n, h);
                    uint64_t key;
                    memcpy(&key, h, 8);
                    int fresh = add(&s, key | 1);
                    if (day) {
                        many++;
                        if (fresh) {
                            size_t c = ZSTD_compressCCtx(z, out, ZSTD_compressBound(8 << 20), p, n, 1);
                            new++, raw += n, sent += (c < n ? c : n) + 17;
                        }
                    }
                    p += n, left -= n;
                }
            }
            clock_gettime(CLOCK_MONOTONIC, &t1);
            printf("%-5s %5d KiB %10zu %12zu %14.1f %14.1f %10.2f   %.1f s\n", fixed ? "fixed" : "cut", 1 << (bits - 10), many, new,
                   raw / 1048576.0, sent / 1048576.0, many * 52 / 1048576.0, (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9);
            free(s.slots);
        }
    // Everything once, as the first backup sends it.
    size_t sent = 0;
    const uint8_t *p = b;
    for (size_t left = b_len, n; left; p += n, left -= n) { n = cut(p, left, 16); size_t c = ZSTD_compressCCtx(z, out, ZSTD_compressBound(8 << 20), p, n, 1); sent += c < n ? c : n; }
    printf("the first time: %.1f MiB\n", sent / 1048576.0);
    return 0;
}
