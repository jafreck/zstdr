#define _POSIX_C_SOURCE 200809L
#define ZSTD_STATIC_LINKING_ONLY
#define ZDICT_STATIC_LINKING_ONLY

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "zdict.h"
#include "zstd.h"
#include "zstd_errors.h"

static void die(const char *msg) {
    fprintf(stderr, "c_ref_driver error: %s\n", msg);
    exit(2);
}

static void die_zstd(const char *ctx, size_t code) {
    fprintf(stderr, "c_ref_driver zstd error (%s): %s (code=%u)\n",
            ctx, ZSTD_getErrorName(code), (unsigned)ZSTD_getErrorCode(code));
    exit(1);
}

static uint8_t *read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "c_ref_driver: cannot open %s: %s\n", path, strerror(errno));
        exit(2);
    }
    if (fseek(f, 0, SEEK_END) != 0) die("fseek end failed");
    long sz = ftell(f);
    if (sz < 0) die("ftell failed");
    if (fseek(f, 0, SEEK_SET) != 0) die("fseek set failed");
    size_t len = (size_t)sz;
    uint8_t *buf = (uint8_t *)malloc(len > 0 ? len : 1);
    if (!buf) die("malloc failed");
    if (len > 0 && fread(buf, 1, len, f) != len) {
        fclose(f);
        free(buf);
        die("fread failed");
    }
    fclose(f);
    *out_len = len;
    return buf;
}

static void write_file(const char *path, const uint8_t *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) {
        fprintf(stderr, "c_ref_driver: cannot write %s: %s\n", path, strerror(errno));
        exit(2);
    }
    if (len > 0 && fwrite(buf, 1, len, f) != len) {
        fclose(f);
        die("fwrite failed");
    }
    fclose(f);
}

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) die("clock_gettime failed");
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

static double median_of(const double *vals, size_t n) {
    if (n == 0) return 0.0;
    double *copy = (double *)malloc(n * sizeof(double));
    if (!copy) die("malloc failed");
    memcpy(copy, vals, n * sizeof(double));
    qsort(copy, n, sizeof(double), cmp_double);
    double med = (n % 2 == 1) ? copy[n / 2] : 0.5 * (copy[n / 2 - 1] + copy[n / 2]);
    free(copy);
    return med;
}

static ZSTD_dictContentType_e parse_dict_type(const char *s) {
    if (strcmp(s, "auto") == 0) return ZSTD_dct_auto;
    if (strcmp(s, "raw") == 0) return ZSTD_dct_rawContent;
    if (strcmp(s, "full") == 0) return ZSTD_dct_fullDict;
    die("invalid --dict-type (expected auto|raw|full)");
    return ZSTD_dct_auto;
}

static ZSTD_format_e parse_format(const char *s) {
    if (strcmp(s, "standard") == 0) return ZSTD_f_zstd1;
    if (strcmp(s, "magicless") == 0) return ZSTD_f_zstd1_magicless;
    die("invalid --format (expected standard|magicless)");
    return ZSTD_f_zstd1;
}

static int cmd_version(void) {
    printf("{\"version_number\":%u,\"version_string\":\"%s\",\"min_level\":%d,\"max_level\":%d,\"default_level\":%d}\n",
           ZSTD_versionNumber(),
           ZSTD_versionString(),
           ZSTD_minCLevel(),
           ZSTD_maxCLevel(),
           ZSTD_defaultCLevel());
    return 0;
}

static int cmd_cparams(int argc, char **argv) {
    int level = 3;
    unsigned long long src_size = 0;
    size_t dict_size = 0;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--level") == 0 && i + 1 < argc) {
            level = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--src-size") == 0 && i + 1 < argc) {
            src_size = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--dict-size") == 0 && i + 1 < argc) {
            dict_size = (size_t)strtoull(argv[++i], NULL, 10);
        } else {
            die("unknown option for cparams");
        }
    }
    ZSTD_compressionParameters p = ZSTD_getCParams(level, src_size, dict_size);
    printf("{\"level\":%d,\"src_size\":%llu,\"dict_size\":%zu,"
           "\"window_log\":%u,\"chain_log\":%u,\"hash_log\":%u,"
           "\"search_log\":%u,\"min_match\":%u,\"target_length\":%u,\"strategy\":%d}\n",
           level, src_size, dict_size,
           p.windowLog, p.chainLog, p.hashLog,
           p.searchLog, p.minMatch, p.targetLength, (int)p.strategy);
    return 0;
}

static int cmd_cparam_sweep(int argc, char **argv) {
    int min_level = -10;
    int max_level = 22;
    unsigned long long src_size = 0;
    size_t dict_size = 0;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--min-level") == 0 && i + 1 < argc) {
            min_level = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--max-level") == 0 && i + 1 < argc) {
            max_level = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--src-size") == 0 && i + 1 < argc) {
            src_size = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--dict-size") == 0 && i + 1 < argc) {
            dict_size = (size_t)strtoull(argv[++i], NULL, 10);
        } else {
            die("unknown option for cparam-sweep");
        }
    }
    for (int lvl = min_level; lvl <= max_level; lvl++) {
        ZSTD_compressionParameters p = ZSTD_getCParams(lvl, src_size, dict_size);
        printf("%d\t%u\t%u\t%u\t%u\t%u\t%u\t%d\n",
               lvl, p.windowLog, p.chainLog, p.hashLog,
               p.searchLog, p.minMatch, p.targetLength, (int)p.strategy);
    }
    return 0;
}

static void set_cparam_checked(ZSTD_CCtx *cctx, ZSTD_cParameter param, int val, const char *name) {
    size_t r = ZSTD_CCtx_setParameter(cctx, param, val);
    if (ZSTD_isError(r)) die_zstd(name, r);
}

static int cmd_compress(int argc, char **argv) {
    ZSTD_CCtx *cctx = ZSTD_createCCtx();
    if (!cctx) die("ZSTD_createCCtx failed");

    const char *dict_path = NULL;
    const char *prefix_path = NULL;
    ZSTD_dictContentType_e dict_type = ZSTD_dct_auto;
    int has_pledged = 0;
    unsigned long long pledged_size = ZSTD_CONTENTSIZE_UNKNOWN;
    int streaming = 0;
    size_t in_chunk = 0;
    size_t out_chunk = 0;
    size_t flush_every = 0;
    const char *pos[2] = {NULL, NULL};
    int npos = 0;

    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--level") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_compressionLevel, atoi(argv[++i]), "level");
        } else if (strcmp(a, "--window-log") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_windowLog, atoi(argv[++i]), "windowLog");
        } else if (strcmp(a, "--chain-log") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_chainLog, atoi(argv[++i]), "chainLog");
        } else if (strcmp(a, "--hash-log") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_hashLog, atoi(argv[++i]), "hashLog");
        } else if (strcmp(a, "--search-log") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_searchLog, atoi(argv[++i]), "searchLog");
        } else if (strcmp(a, "--min-match") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_minMatch, atoi(argv[++i]), "minMatch");
        } else if (strcmp(a, "--target-length") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_targetLength, atoi(argv[++i]), "targetLength");
        } else if (strcmp(a, "--strategy") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_strategy, atoi(argv[++i]), "strategy");
        } else if (strcmp(a, "--checksum") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_checksumFlag, atoi(argv[++i]), "checksumFlag");
        } else if (strcmp(a, "--content-size") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_contentSizeFlag, atoi(argv[++i]), "contentSizeFlag");
        } else if (strcmp(a, "--dict-id") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_dictIDFlag, atoi(argv[++i]), "dictIDFlag");
        } else if (strcmp(a, "--workers") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_nbWorkers, atoi(argv[++i]), "nbWorkers");
        } else if (strcmp(a, "--job-size") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_jobSize, atoi(argv[++i]), "jobSize");
        } else if (strcmp(a, "--overlap-log") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_overlapLog, atoi(argv[++i]), "overlapLog");
        } else if (strcmp(a, "--ldm") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_enableLongDistanceMatching, atoi(argv[++i]), "ldm");
        } else if (strcmp(a, "--ldm-hash-log") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_ldmHashLog, atoi(argv[++i]), "ldmHashLog");
        } else if (strcmp(a, "--ldm-min-match") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_ldmMinMatch, atoi(argv[++i]), "ldmMinMatch");
        } else if (strcmp(a, "--ldm-bucket-size-log") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_ldmBucketSizeLog, atoi(argv[++i]), "ldmBucketSizeLog");
        } else if (strcmp(a, "--ldm-hash-rate-log") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_ldmHashRateLog, atoi(argv[++i]), "ldmHashRateLog");
        } else if (strcmp(a, "--rsyncable") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_rsyncable, atoi(argv[++i]), "rsyncable");
        } else if (strcmp(a, "--literal-compression") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_literalCompressionMode, atoi(argv[++i]), "literalCompressionMode");
        } else if (strcmp(a, "--row-match-finder") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_useRowMatchFinder, atoi(argv[++i]), "useRowMatchFinder");
        } else if (strcmp(a, "--target-cblock-size") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_targetCBlockSize, atoi(argv[++i]), "targetCBlockSize");
        } else if (strcmp(a, "--src-size-hint") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_srcSizeHint, atoi(argv[++i]), "srcSizeHint");
        } else if (strcmp(a, "--format") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_format, (int)parse_format(argv[++i]), "format");
        } else if (strcmp(a, "--force-max-window") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_forceMaxWindow, atoi(argv[++i]), "forceMaxWindow");
        } else if (strcmp(a, "--max-block-size") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_maxBlockSize, atoi(argv[++i]), "maxBlockSize");
        } else if (strcmp(a, "--dedicated-dict-search") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_enableDedicatedDictSearch, atoi(argv[++i]), "dedicatedDictSearch");
        } else if (strcmp(a, "--block-splitter-level") == 0 && i + 1 < argc) {
            set_cparam_checked(cctx, ZSTD_c_blockSplitterLevel, atoi(argv[++i]), "blockSplitterLevel");
        } else if (strcmp(a, "--dict") == 0 && i + 1 < argc) {
            dict_path = argv[++i];
        } else if (strcmp(a, "--dict-type") == 0 && i + 1 < argc) {
            dict_type = parse_dict_type(argv[++i]);
        } else if (strcmp(a, "--prefix") == 0 && i + 1 < argc) {
            prefix_path = argv[++i];
        } else if (strcmp(a, "--pledged-size") == 0 && i + 1 < argc) {
            has_pledged = 1;
            const char *v = argv[++i];
            pledged_size = (strcmp(v, "unknown") == 0) ? ZSTD_CONTENTSIZE_UNKNOWN : strtoull(v, NULL, 10);
        } else if (strcmp(a, "--streaming") == 0) {
            streaming = 1;
        } else if (strcmp(a, "--in-chunk") == 0 && i + 1 < argc) {
            in_chunk = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(a, "--out-chunk") == 0 && i + 1 < argc) {
            out_chunk = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(a, "--flush-every") == 0 && i + 1 < argc) {
            flush_every = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (a[0] != '-' && npos < 2) {
            pos[npos++] = a;
        } else {
            fprintf(stderr, "unknown compress arg: %s\n", a);
            exit(2);
        }
    }
    if (npos != 2) die("compress requires <in_file> <out_file>");

    uint8_t *dict_buf = NULL;
    size_t dict_len = 0;
    if (dict_path) {
        dict_buf = read_file(dict_path, &dict_len);
        size_t r = ZSTD_CCtx_loadDictionary_advanced(cctx, dict_buf, dict_len, ZSTD_dlm_byCopy, dict_type);
        if (ZSTD_isError(r)) die_zstd("loadDictionary", r);
    }
    uint8_t *prefix_buf = NULL;
    size_t prefix_len = 0;
    if (prefix_path) {
        prefix_buf = read_file(prefix_path, &prefix_len);
        size_t r = ZSTD_CCtx_refPrefix_advanced(cctx, prefix_buf, prefix_len, dict_type);
        if (ZSTD_isError(r)) die_zstd("refPrefix", r);
    }

    size_t src_len = 0;
    uint8_t *src = read_file(pos[0], &src_len);

    if (!streaming) {
        size_t cap = ZSTD_compressBound(src_len);
        uint8_t *dst = (uint8_t *)malloc(cap > 0 ? cap : 1);
        if (!dst) die("malloc dst failed");
        size_t written = ZSTD_compress2(cctx, dst, cap, src, src_len);
        if (ZSTD_isError(written)) die_zstd("compress2", written);
        write_file(pos[1], dst, written);
        free(dst);
    } else {
        if (has_pledged) {
            size_t r = ZSTD_CCtx_setPledgedSrcSize(cctx, pledged_size);
            if (ZSTD_isError(r)) die_zstd("setPledgedSrcSize", r);
        }
        size_t ic = in_chunk ? in_chunk : ZSTD_CStreamInSize();
        size_t oc = out_chunk ? out_chunk : ZSTD_CStreamOutSize();
        uint8_t *out_tmp = (uint8_t *)malloc(oc);
        if (!out_tmp) die("malloc out_tmp failed");
        size_t out_cap = ZSTD_compressBound(src_len) + 4096;
        uint8_t *out_all = (uint8_t *)malloc(out_cap);
        if (!out_all) die("malloc out_all failed");
        size_t out_len = 0;
        size_t offset = 0;
        size_t chunks_since_flush = 0;

        while (offset < src_len) {
            size_t take = src_len - offset;
            if (take > ic) take = ic;
            ZSTD_inBuffer inb = { src + offset, take, 0 };
            chunks_since_flush++;
            ZSTD_EndDirective mode = (flush_every > 0 && chunks_since_flush >= flush_every)
                                     ? ZSTD_e_flush : ZSTD_e_continue;
            if (mode == ZSTD_e_flush) chunks_since_flush = 0;
            for (;;) {
                ZSTD_outBuffer outb = { out_tmp, oc, 0 };
                size_t rem = ZSTD_compressStream2(cctx, &outb, &inb, mode);
                if (ZSTD_isError(rem)) die_zstd("compressStream2", rem);
                if (out_len + outb.pos > out_cap) {
                    out_cap = (out_len + outb.pos) * 2 + 4096;
                    out_all = (uint8_t *)realloc(out_all, out_cap);
                    if (!out_all) die("realloc out_all failed");
                }
                if (outb.pos > 0) {
                    memcpy(out_all + out_len, out_tmp, outb.pos);
                    out_len += outb.pos;
                }
                if (mode == ZSTD_e_continue) {
                    if (inb.pos == inb.size) break;
                } else {
                    if (inb.pos == inb.size && rem == 0) break;
                }
            }
            offset += take;
        }
        ZSTD_inBuffer empty = { NULL, 0, 0 };
        for (;;) {
            ZSTD_outBuffer outb = { out_tmp, oc, 0 };
            size_t rem = ZSTD_compressStream2(cctx, &outb, &empty, ZSTD_e_end);
            if (ZSTD_isError(rem)) die_zstd("compressStream2 end", rem);
            if (out_len + outb.pos > out_cap) {
                out_cap = (out_len + outb.pos) * 2 + 4096;
                out_all = (uint8_t *)realloc(out_all, out_cap);
                if (!out_all) die("realloc out_all failed");
            }
            if (outb.pos > 0) {
                memcpy(out_all + out_len, out_tmp, outb.pos);
                out_len += outb.pos;
            }
            if (rem == 0) break;
        }
        write_file(pos[1], out_all, out_len);
        free(out_tmp);
        free(out_all);
    }

    free(src);
    free(dict_buf);
    free(prefix_buf);
    ZSTD_freeCCtx(cctx);
    return 0;
}

static void set_dparam_checked(ZSTD_DCtx *dctx, ZSTD_dParameter param, int val, const char *name) {
    size_t r = ZSTD_DCtx_setParameter(dctx, param, val);
    if (ZSTD_isError(r)) die_zstd(name, r);
}

static int cmd_decompress(int argc, char **argv) {
    ZSTD_DCtx *dctx = ZSTD_createDCtx();
    if (!dctx) die("ZSTD_createDCtx failed");

    const char *dict_path = NULL;
    const char *prefix_path = NULL;
    ZSTD_dictContentType_e dict_type = ZSTD_dct_auto;
    int streaming = 0;
    size_t in_chunk = 0;
    size_t out_chunk = 0;
    const char *pos[2] = {NULL, NULL};
    int npos = 0;

    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--format") == 0 && i + 1 < argc) {
            set_dparam_checked(dctx, ZSTD_d_format, (int)parse_format(argv[++i]), "format");
        } else if (strcmp(a, "--window-log-max") == 0 && i + 1 < argc) {
            set_dparam_checked(dctx, ZSTD_d_windowLogMax, atoi(argv[++i]), "windowLogMax");
        } else if (strcmp(a, "--ignore-checksum") == 0 && i + 1 < argc) {
            set_dparam_checked(dctx, ZSTD_d_forceIgnoreChecksum, atoi(argv[++i]), "forceIgnoreChecksum");
        } else if (strcmp(a, "--max-block-size") == 0 && i + 1 < argc) {
            set_dparam_checked(dctx, ZSTD_d_maxBlockSize, atoi(argv[++i]), "maxBlockSize");
        } else if (strcmp(a, "--dict") == 0 && i + 1 < argc) {
            dict_path = argv[++i];
        } else if (strcmp(a, "--dict-type") == 0 && i + 1 < argc) {
            dict_type = parse_dict_type(argv[++i]);
        } else if (strcmp(a, "--prefix") == 0 && i + 1 < argc) {
            prefix_path = argv[++i];
        } else if (strcmp(a, "--streaming") == 0) {
            streaming = 1;
        } else if (strcmp(a, "--in-chunk") == 0 && i + 1 < argc) {
            in_chunk = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (strcmp(a, "--out-chunk") == 0 && i + 1 < argc) {
            out_chunk = (size_t)strtoull(argv[++i], NULL, 10);
        } else if (a[0] != '-' && npos < 2) {
            pos[npos++] = a;
        } else {
            fprintf(stderr, "unknown decompress arg: %s\n", a);
            exit(2);
        }
    }
    if (npos != 2) die("decompress requires <in_file> <out_file>");

    uint8_t *dict_buf = NULL;
    size_t dict_len = 0;
    if (dict_path) {
        dict_buf = read_file(dict_path, &dict_len);
        size_t r = ZSTD_DCtx_loadDictionary_advanced(dctx, dict_buf, dict_len, ZSTD_dlm_byCopy, dict_type);
        if (ZSTD_isError(r)) die_zstd("loadDictionary", r);
    }
    uint8_t *prefix_buf = NULL;
    size_t prefix_len = 0;
    if (prefix_path) {
        prefix_buf = read_file(prefix_path, &prefix_len);
        size_t r = ZSTD_DCtx_refPrefix_advanced(dctx, prefix_buf, prefix_len, dict_type);
        if (ZSTD_isError(r)) die_zstd("refPrefix", r);
    }

    size_t src_len = 0;
    uint8_t *src = read_file(pos[0], &src_len);

    if (!streaming && src_len > 0) {
        unsigned long long bound = ZSTD_decompressBound(src, src_len);
        if (bound != ZSTD_CONTENTSIZE_ERROR) {
            size_t cap = (size_t)bound;
            uint8_t *dst = (uint8_t *)malloc(cap > 0 ? cap : 1);
            if (!dst) die("malloc dst failed");
            size_t written = ZSTD_decompressDCtx(dctx, dst, cap, src, src_len);
            if (ZSTD_isError(written)) die_zstd("decompressDCtx", written);
            write_file(pos[1], dst, written);
            free(dst);
            free(src);
            free(dict_buf);
            free(prefix_buf);
            ZSTD_freeDCtx(dctx);
            return 0;
        }
    }

    size_t ic = in_chunk ? in_chunk : ZSTD_DStreamInSize();
    size_t oc = out_chunk ? out_chunk : ZSTD_DStreamOutSize();
    uint8_t *out_tmp = (uint8_t *)malloc(oc);
    if (!out_tmp) die("malloc out_tmp failed");
    size_t out_cap = src_len * 4 + 4096;
    uint8_t *out_all = (uint8_t *)malloc(out_cap);
    if (!out_all) die("malloc out_all failed");
    size_t out_len = 0;
    size_t offset = 0;
    size_t last_ret = 0;

    while (offset < src_len) {
        size_t take = src_len - offset;
        if (take > ic) take = ic;
        ZSTD_inBuffer inb = { src + offset, take, 0 };
        while (inb.pos < inb.size) {
            ZSTD_outBuffer outb = { out_tmp, oc, 0 };
            size_t prev_in = inb.pos;
            last_ret = ZSTD_decompressStream(dctx, &outb, &inb);
            if (ZSTD_isError(last_ret)) die_zstd("decompressStream", last_ret);
            if (out_len + outb.pos > out_cap) {
                out_cap = (out_len + outb.pos) * 2 + 4096;
                out_all = (uint8_t *)realloc(out_all, out_cap);
                if (!out_all) die("realloc out_all failed");
            }
            if (outb.pos > 0) {
                memcpy(out_all + out_len, out_tmp, outb.pos);
                out_len += outb.pos;
            }
            if (inb.pos == prev_in && outb.pos == 0) {
                die("decompressStream stalled");
            }
        }
        offset += take;
    }
    if (last_ret != 0) {
        fprintf(stderr, "c_ref_driver zstd error (decompressStream): truncated frame (last_ret=%zu)\n", last_ret);
        exit(1);
    }

    write_file(pos[1], out_all, out_len);
    free(out_tmp);
    free(out_all);
    free(src);
    free(dict_buf);
    free(prefix_buf);
    ZSTD_freeDCtx(dctx);
    return 0;
}

static int cmd_frame_info(int argc, char **argv) {
    ZSTD_format_e fmt = ZSTD_f_zstd1;
    const char *path = NULL;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--format") == 0 && i + 1 < argc) {
            fmt = parse_format(argv[++i]);
        } else if (argv[i][0] != '-') {
            path = argv[i];
        } else {
            die("unknown frame-info arg");
        }
    }
    if (!path) die("frame-info requires <in_file>");
    size_t len = 0;
    uint8_t *buf = read_file(path, &len);
    ZSTD_FrameHeader fh;
    memset(&fh, 0, sizeof(fh));
    size_t hdr_ret = ZSTD_getFrameHeader_advanced(&fh, buf, len, fmt);
    if (ZSTD_isError(hdr_ret)) die_zstd("getFrameHeader_advanced", hdr_ret);
    if (hdr_ret > 0) die("incomplete frame header");
    size_t comp_size = (fmt == ZSTD_f_zstd1) ? ZSTD_findFrameCompressedSize(buf, len) : len;
    if (ZSTD_isError(comp_size)) die_zstd("findFrameCompressedSize", comp_size);
    int is_skip = (fh.frameType == ZSTD_skippableFrame);
    printf("{\"is_skippable\":%s,\"content_size\":", is_skip ? "true" : "false");
    if (fh.frameContentSize == ZSTD_CONTENTSIZE_UNKNOWN) {
        printf("null");
    } else {
        printf("%llu", fh.frameContentSize);
    }
    printf(",\"window_size\":%llu,\"block_size_max\":%u,\"header_size\":%u,"
           "\"dict_id\":%u,\"checksum\":%s,\"compressed_size\":%zu}\n",
           fh.windowSize, fh.blockSizeMax, fh.headerSize,
           fh.dictID, fh.checksumFlag ? "true" : "false", comp_size);
    free(buf);
    return 0;
}

static int cmd_train(int argc, char **argv) {
    const char *algo = "default";
    const char *out_path = NULL;
    const char *content_path = NULL;
    size_t max_dict = 112640;
    int level = 3;
    unsigned dict_id = 0;
    unsigned k = 0, d = 0, steps = 0, f = 0, accel = 0, selectivity = 0;
    const char **samples = (const char **)malloc((size_t)argc * sizeof(char *));
    int nsamples = 0;
    if (!samples) die("malloc samples failed");

    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--algo") == 0 && i + 1 < argc) algo = argv[++i];
        else if (strcmp(a, "--out") == 0 && i + 1 < argc) out_path = argv[++i];
        else if (strcmp(a, "--content") == 0 && i + 1 < argc) content_path = argv[++i];
        else if (strcmp(a, "--max-dict") == 0 && i + 1 < argc) max_dict = (size_t)strtoull(argv[++i], NULL, 10);
        else if (strcmp(a, "--level") == 0 && i + 1 < argc) level = atoi(argv[++i]);
        else if (strcmp(a, "--dict-id") == 0 && i + 1 < argc) dict_id = (unsigned)strtoul(argv[++i], NULL, 10);
        else if (strcmp(a, "--k") == 0 && i + 1 < argc) k = (unsigned)strtoul(argv[++i], NULL, 10);
        else if (strcmp(a, "--d") == 0 && i + 1 < argc) d = (unsigned)strtoul(argv[++i], NULL, 10);
        else if (strcmp(a, "--steps") == 0 && i + 1 < argc) steps = (unsigned)strtoul(argv[++i], NULL, 10);
        else if (strcmp(a, "--f") == 0 && i + 1 < argc) f = (unsigned)strtoul(argv[++i], NULL, 10);
        else if (strcmp(a, "--accel") == 0 && i + 1 < argc) accel = (unsigned)strtoul(argv[++i], NULL, 10);
        else if (strcmp(a, "--selectivity") == 0 && i + 1 < argc) selectivity = (unsigned)strtoul(argv[++i], NULL, 10);
        else if (a[0] != '-') samples[nsamples++] = a;
        else { fprintf(stderr, "unknown train arg: %s\n", a); exit(2); }
    }
    if (!out_path || nsamples == 0) die("train requires --out <file> and at least one sample");

    size_t *sizes = (size_t *)malloc((size_t)nsamples * sizeof(size_t));
    uint8_t **raws = (uint8_t **)malloc((size_t)nsamples * sizeof(uint8_t *));
    size_t total = 0;
    for (int i = 0; i < nsamples; i++) {
        raws[i] = read_file(samples[i], &sizes[i]);
        total += sizes[i];
    }
    uint8_t *concat = (uint8_t *)malloc(total > 0 ? total : 1);
    size_t off = 0;
    for (int i = 0; i < nsamples; i++) {
        memcpy(concat + off, raws[i], sizes[i]);
        off += sizes[i];
        free(raws[i]);
    }
    free(raws);

    uint8_t *dict_buf = (uint8_t *)malloc(max_dict);
    if (!dict_buf) die("malloc dict_buf failed");
    size_t res = 0;

    if (strcmp(algo, "default") == 0) {
        res = ZDICT_trainFromBuffer(dict_buf, max_dict, concat, sizes, (unsigned)nsamples);
    } else if (strcmp(algo, "fastcover") == 0) {
        ZDICT_fastCover_params_t params;
        memset(&params, 0, sizeof(params));
        params.k = k;
        params.d = d;
        params.steps = steps;
        params.f = f;
        params.accel = accel;
        params.zParams.compressionLevel = level;
        params.zParams.dictID = dict_id;
        res = ZDICT_optimizeTrainFromBuffer_fastCover(dict_buf, max_dict, concat, sizes, (unsigned)nsamples, &params);
    } else if (strcmp(algo, "cover") == 0) {
        ZDICT_cover_params_t params;
        memset(&params, 0, sizeof(params));
        params.k = k;
        params.d = d;
        params.steps = steps;
        params.zParams.compressionLevel = level;
        params.zParams.dictID = dict_id;
        res = ZDICT_optimizeTrainFromBuffer_cover(dict_buf, max_dict, concat, sizes, (unsigned)nsamples, &params);
    } else if (strcmp(algo, "legacy") == 0) {
        ZDICT_legacy_params_t params;
        memset(&params, 0, sizeof(params));
        params.selectivityLevel = selectivity;
        params.zParams.compressionLevel = level;
        params.zParams.dictID = dict_id;
        res = ZDICT_trainFromBuffer_legacy(dict_buf, max_dict, concat, sizes, (unsigned)nsamples, params);
    } else if (strcmp(algo, "finalize") == 0) {
        if (!content_path) die("finalize requires --content <file>");
        size_t content_len = 0;
        uint8_t *content = read_file(content_path, &content_len);
        ZDICT_params_t zp;
        memset(&zp, 0, sizeof(zp));
        zp.compressionLevel = level;
        zp.dictID = dict_id;
        res = ZDICT_finalizeDictionary(dict_buf, max_dict, content, content_len, concat, sizes, (unsigned)nsamples, zp);
        free(content);
    } else {
        die("unknown --algo");
    }

    if (ZDICT_isError(res)) {
        fprintf(stderr, "c_ref_driver zdict error (%s): %s\n", algo, ZDICT_getErrorName(res));
        exit(1);
    }
    write_file(out_path, dict_buf, res);
    printf("{\"dict_size\":%zu,\"dict_id\":%u}\n", res, ZDICT_getDictID(dict_buf, res));

    free(dict_buf);
    free(concat);
    free(sizes);
    free(samples);
    return 0;
}

static int cmd_bench(int argc, char **argv) {
    int level = 3;
    int workers = 0;
    int ldm = 0;
    int window_log = 0;
    int checksum = 1;
    int warmup = 1;
    int iters = 5;
    uint64_t min_ns = 150000000ULL; /* 150ms per trial sample for low timer jitter */
    const char *dict_path = NULL;
    const char *decode_frame_path = NULL;
    const char *write_frame_path = NULL;
    const char *in_path = NULL;

    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--level") == 0 && i + 1 < argc) level = atoi(argv[++i]);
        else if (strcmp(a, "--workers") == 0 && i + 1 < argc) workers = atoi(argv[++i]);
        else if (strcmp(a, "--ldm") == 0 && i + 1 < argc) ldm = atoi(argv[++i]);
        else if (strcmp(a, "--window-log") == 0 && i + 1 < argc) window_log = atoi(argv[++i]);
        else if (strcmp(a, "--checksum") == 0 && i + 1 < argc) checksum = atoi(argv[++i]);
        else if (strcmp(a, "--warmup") == 0 && i + 1 < argc) warmup = atoi(argv[++i]);
        else if (strcmp(a, "--iters") == 0 && i + 1 < argc) iters = atoi(argv[++i]);
        else if (strcmp(a, "--min-ms") == 0 && i + 1 < argc) min_ns = strtoull(argv[++i], NULL, 10) * 1000000ULL;
        else if (strcmp(a, "--dict") == 0 && i + 1 < argc) dict_path = argv[++i];
        else if (strcmp(a, "--decode-frame") == 0 && i + 1 < argc) decode_frame_path = argv[++i];
        else if (strcmp(a, "--write-frame") == 0 && i + 1 < argc) write_frame_path = argv[++i];
        else if (a[0] != '-') in_path = a;
        else { fprintf(stderr, "unknown bench arg: %s\n", a); exit(2); }
    }
    if (!in_path) die("bench requires <in_file>");
    if (iters < 1) iters = 1;

    size_t src_len = 0;
    uint8_t *src = read_file(in_path, &src_len);
    uint8_t *dict_buf = NULL;
    size_t dict_len = 0;
    if (dict_path) dict_buf = read_file(dict_path, &dict_len);

    ZSTD_CCtx *cctx = ZSTD_createCCtx();
    ZSTD_DCtx *dctx = ZSTD_createDCtx();
    if (!cctx || !dctx) die("context alloc failed");

    set_cparam_checked(cctx, ZSTD_c_compressionLevel, level, "level");
    set_cparam_checked(cctx, ZSTD_c_checksumFlag, checksum, "checksumFlag");
    if (workers > 0) set_cparam_checked(cctx, ZSTD_c_nbWorkers, workers, "nbWorkers");
    if (ldm > 0) {
        set_cparam_checked(cctx, ZSTD_c_enableLongDistanceMatching, ZSTD_ps_enable, "ldm");
        if (window_log == 0) window_log = 27;
    }
    if (window_log > 0) set_cparam_checked(cctx, ZSTD_c_windowLog, window_log, "windowLog");

    if (dict_buf) {
        size_t r = ZSTD_CCtx_loadDictionary(cctx, dict_buf, dict_len);
        if (ZSTD_isError(r)) die_zstd("CCtx_loadDictionary", r);
        r = ZSTD_DCtx_loadDictionary(dctx, dict_buf, dict_len);
        if (ZSTD_isError(r)) die_zstd("DCtx_loadDictionary", r);
    }

    size_t dst_cap = ZSTD_compressBound(src_len);
    uint8_t *comp = (uint8_t *)malloc(dst_cap > 0 ? dst_cap : 1);
    uint8_t *decomp = (uint8_t *)malloc(src_len > 0 ? src_len : 1);
    if (!comp || !decomp) die("malloc bench buffers failed");

    size_t comp_len = 0;
    for (int w = 0; w < warmup; w++) {
        comp_len = ZSTD_compress2(cctx, comp, dst_cap, src, src_len);
        if (ZSTD_isError(comp_len)) die_zstd("compress2 warmup", comp_len);
    }
    if (warmup == 0) {
        comp_len = ZSTD_compress2(cctx, comp, dst_cap, src, src_len);
        if (ZSTD_isError(comp_len)) die_zstd("compress2", comp_len);
    }
    if (write_frame_path) write_file(write_frame_path, comp, comp_len);

    double *c_samples = (double *)malloc((size_t)iters * sizeof(double));
    double *d_samples = (double *)malloc((size_t)iters * sizeof(double));
    if (!c_samples || !d_samples) die("malloc samples failed");

    for (int t = 0; t < iters; t++) {
        uint64_t t0 = now_ns();
        uint64_t elapsed = 0;
        uint64_t reps = 0;
        do {
            size_t n = ZSTD_compress2(cctx, comp, dst_cap, src, src_len);
            if (ZSTD_isError(n)) die_zstd("compress2 bench", n);
            comp_len = n;
            reps++;
            elapsed = now_ns() - t0;
        } while (elapsed < min_ns);
        double sec = (double)elapsed / 1e9;
        c_samples[t] = ((double)src_len * (double)reps) / (sec * 1e6);
    }

    const uint8_t *dec_src = comp;
    size_t dec_src_len = comp_len;
    uint8_t *ext_frame = NULL;
    if (decode_frame_path) {
        ext_frame = read_file(decode_frame_path, &dec_src_len);
        dec_src = ext_frame;
    }

    int verified = 1;
    for (int w = 0; w < (warmup > 0 ? warmup : 1); w++) {
        size_t n = ZSTD_decompressDCtx(dctx, decomp, src_len, dec_src, dec_src_len);
        if (ZSTD_isError(n)) die_zstd("decompressDCtx warmup", n);
        if (n != src_len || (src_len > 0 && memcmp(decomp, src, src_len) != 0)) verified = 0;
    }

    for (int t = 0; t < iters; t++) {
        uint64_t t0 = now_ns();
        uint64_t elapsed = 0;
        uint64_t reps = 0;
        do {
            size_t n = ZSTD_decompressDCtx(dctx, decomp, src_len, dec_src, dec_src_len);
            if (ZSTD_isError(n)) die_zstd("decompressDCtx bench", n);
            reps++;
            elapsed = now_ns() - t0;
        } while (elapsed < min_ns);
        double sec = (double)elapsed / 1e9;
        d_samples[t] = ((double)src_len * (double)reps) / (sec * 1e6);
    }

    double c_med = median_of(c_samples, (size_t)iters);
    double d_med = median_of(d_samples, (size_t)iters);
    double ratio = (comp_len > 0) ? ((double)src_len / (double)comp_len) : 0.0;

    printf("{\"raw_bytes\":%zu,\"compressed_bytes\":%zu,\"ratio\":%.6f,\"verified\":%s,"
           "\"compress_median_mb_s\":%.4f,\"decompress_median_mb_s\":%.4f,"
           "\"compress_samples_mb_s\":[",
           src_len, comp_len, ratio, verified ? "true" : "false", c_med, d_med);
    for (int t = 0; t < iters; t++) printf("%s%.4f", t ? "," : "", c_samples[t]);
    printf("],\"decompress_samples_mb_s\":[");
    for (int t = 0; t < iters; t++) printf("%s%.4f", t ? "," : "", d_samples[t]);
    printf("]}\n");

    free(c_samples);
    free(d_samples);
    free(ext_frame);
    free(comp);
    free(decomp);
    free(src);
    free(dict_buf);
    ZSTD_freeCCtx(cctx);
    ZSTD_freeDCtx(dctx);
    return verified ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: c_ref_driver <version|cparams|cparam-sweep|compress|decompress|frame-info|train|bench> ...\n");
        return 2;
    }
    if (strcmp(argv[1], "version") == 0) return cmd_version();
    if (strcmp(argv[1], "cparams") == 0) return cmd_cparams(argc, argv);
    if (strcmp(argv[1], "cparam-sweep") == 0) return cmd_cparam_sweep(argc, argv);
    if (strcmp(argv[1], "compress") == 0) return cmd_compress(argc, argv);
    if (strcmp(argv[1], "decompress") == 0) return cmd_decompress(argc, argv);
    if (strcmp(argv[1], "frame-info") == 0) return cmd_frame_info(argc, argv);
    if (strcmp(argv[1], "train") == 0) return cmd_train(argc, argv);
    if (strcmp(argv[1], "bench") == 0) return cmd_bench(argc, argv);
    fprintf(stderr, "unknown subcommand: %s\n", argv[1]);
    return 2;
}
