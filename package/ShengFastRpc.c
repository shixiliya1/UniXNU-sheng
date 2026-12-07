/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#include "ShengFastRpc.h"

/* Ensure struct sizes match mainline drivers/misc/fastrpc.c and hexagonrpcd wire formats. */
typedef struct { uint64_t pv; uint64_t len; } WireRemoteBuf;
typedef struct { uint32_t num; uint32_t pgidx; } WireInvokeBuf;
typedef struct { uint64_t addr; uint64_t size; } WirePhyPage;

_Static_assert(sizeof(FastrpcMsg) == 40, "FastrpcMsg wire size");
_Static_assert(sizeof(FastrpcInvokeRsp) == 16, "FastrpcInvokeRsp wire size");
_Static_assert(sizeof(WireRemoteBuf) == 16, "WireRemoteBuf size");
_Static_assert(sizeof(WireInvokeBuf) == 8, "WireInvokeBuf size");
_Static_assert(sizeof(WirePhyPage) == 16, "WirePhyPage size");

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void put64(uint8_t *p, uint64_t v) {
    put32(p, (uint32_t)v); put32(p + 4, (uint32_t)(v >> 32));
}
static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t get64(const uint8_t *p) {
    return (uint64_t)get32(p) | ((uint64_t)get32(p + 4) << 32);
}

static void fr_memset(void *dst, uint8_t val, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0; i < n; ++i) d[i] = val;
}
static void fr_memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
}
static size_t fr_strlen(const char *s) {
    size_t n = 0;
    while (s[n]) ++n;
    return n;
}
static int fr_strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}
static int fr_strncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (a[i] != b[i] || !a[i]) return (int)(uint8_t)a[i] - (int)(uint8_t)b[i];
    }
    return 0;
}
static int fr_contains(const char *hay, const char *needle) {
    const size_t nlen = fr_strlen(needle);
    if (!nlen) return 1;
    for (size_t i = 0; hay[i]; ++i) {
        if (!fr_strncmp(hay + i, needle, nlen)) return 1;
    }
    return 0;
}

static uint32_t align_up32(uint32_t v, uint32_t a) { return (v + (a - 1u)) & ~(a - 1u); }

static void fs_log(ShengSensorsFs *fs, const char *tag, const char *arg, uint32_t num) {
    char tmp[96];
    uint32_t n = 0;
    if (tag) { for (uint32_t i = 0; tag[i] && n + 1 < sizeof tmp; ++i) tmp[n++] = tag[i]; }
    if (arg) {
        if (n + 1 < sizeof tmp) tmp[n++] = ':';
        for (uint32_t i = 0; arg[i] && n + 1 < sizeof tmp; ++i) tmp[n++] = arg[i];
    }
    if (num) {
        if (n + 1 < sizeof tmp) tmp[n++] = '#';
        char d[10]; uint32_t k = 0;
        do { d[k++] = (char)('0' + (num % 10u)); num /= 10u; } while (num && k < 10);
        while (k && n + 1 < sizeof tmp) tmp[n++] = d[--k];
    }
    if (n + 1 < sizeof tmp) tmp[n++] = ';';
    if (fs->log_len + n < SHENG_FS_LOG_CAP) {
        fr_memcpy(fs->log + fs->log_len, tmp, n);
        fs->log_len += n;
        fs->log[fs->log_len] = 0;
    }
    if (n + 1u < SHENG_FS_TAIL_CAP) {
        if (fs->tail_len + n >= SHENG_FS_TAIL_CAP) {
            uint32_t drop = (fs->tail_len + n) - (SHENG_FS_TAIL_CAP - 1u);
            while (drop < fs->tail_len && fs->tail_log[drop - 1u] != ';') ++drop;
            if (drop >= fs->tail_len) {
                fs->tail_len = 0;
            } else {
                const uint32_t keep = fs->tail_len - drop;
                for (uint32_t i = 0; i < keep; ++i) fs->tail_log[i] = fs->tail_log[drop + i];
                fs->tail_len = keep;
            }
        }
        fr_memcpy(fs->tail_log + fs->tail_len, tmp, n);
        fs->tail_len += n;
        fs->tail_log[fs->tail_len] = 0;
    }
}

int fastrpc_pack_invoke(uint8_t *dma_va, uint32_t dma_cap, uint64_t dsp_addr,
                        int32_t client_id, int32_t tid, uint64_t ctx_id,
                        uint32_t handle, uint32_t sc,
                        const FastrpcArg *args, uint32_t arg_count,
                        FastrpcMsg *msg_out, uint32_t *out_offs) {
    if (!dma_va || !msg_out || ((uintptr_t)dma_va & (FASTRPC_PAGE_SIZE - 1u)) || (dsp_addr & (FASTRPC_PAGE_SIZE - 1u)))
        return -1;
    const uint32_t inbufs = FASTRPC_SCALARS_INBUFS(sc);
    const uint32_t outbufs = FASTRPC_SCALARS_OUTBUFS(sc);
    const uint32_t n = inbufs + outbufs;
    if (FASTRPC_SCALARS_INHANDLES(sc) || FASTRPC_SCALARS_OUTHANDLES(sc) || n > FASTRPC_MAX_ARGS || n != arg_count)
        return -1;

    const uint32_t metalen = (uint32_t)((sizeof(WireRemoteBuf) + sizeof(WireInvokeBuf) + sizeof(WirePhyPage)) * n +
                                        sizeof(uint64_t) * FASTRPC_MAX_FDLIST +
                                        sizeof(uint32_t) * FASTRPC_MAX_CRCLIST + sizeof(uint32_t));
    uint32_t off = align_up32(metalen, FASTRPC_ALIGN);
    if (off > dma_cap) return -1;
    fr_memset(dma_va, 0, off);

    WireRemoteBuf *rpra = (WireRemoteBuf *)dma_va;
    WireInvokeBuf *list = (WireInvokeBuf *)(rpra + n);
    WirePhyPage *pages = (WirePhyPage *)(list + n);

    for (uint32_t i = 0; i < n; ++i) {
        const uint32_t len = args ? args[i].len : 0u;
        rpra[i].len = len;
        list[i].num = len ? 1u : 0u;
        list[i].pgidx = i;
        if (!len) {
            if (out_offs) out_offs[i] = 0;
            continue;
        }
        off = align_up32(off, FASTRPC_ALIGN);
        if (len > dma_cap || off > dma_cap - len) return -1;
        const uint64_t va = (uint64_t)(uintptr_t)(dma_va + off);
        const uint64_t da = dsp_addr + off;
        rpra[i].pv = va;
        pages[i].addr = da & ~((uint64_t)FASTRPC_PAGE_SIZE - 1ULL);
        const uint64_t pg_start = va >> 12;
        const uint64_t pg_end = (va + len - 1ULL) >> 12;
        pages[i].size = (pg_end - pg_start + 1ULL) * FASTRPC_PAGE_SIZE;
        if (i < inbufs && args[i].ptr) fr_memcpy(dma_va + off, args[i].ptr, len);
        else fr_memset(dma_va + off, 0, len);
        if (out_offs) out_offs[i] = off;
        off += len;
    }

    const uint32_t total = align_up32(off, FASTRPC_PAGE_SIZE);
    if (total > dma_cap) return -1;

    msg_out->client_id = client_id;
    msg_out->tid = tid;
    msg_out->ctx = ctx_id;
    msg_out->handle = handle;
    msg_out->sc = sc;
    msg_out->addr = dsp_addr;
    msg_out->size = total;
    return 0;
}

int fastrpc_iobuf_decode(const uint8_t *src, uint32_t src_len, uint32_t sc,
                         FastrpcIoBuf *out_bufs, uint32_t max_bufs) {
    if (!out_bufs) return -1;
    const uint32_t n = FASTRPC_SCALARS_INBUFS(sc);
    if (n > max_bufs) return -1;
    uint32_t off = 0, align = 0;
    for (uint32_t i = 0; i < n; ++i) {
        if (off + 4u > src_len) return -1;
        const uint32_t sz = get32(src + off);
        off += 4u;
        align = (align + 4u) & 7u;
        if (sz > 0u) {
            if (align) {
                const uint32_t pad = 8u - align;
                if (off + pad > src_len) return -1;
                off += pad;
                align = 0;
            }
            if (sz > src_len || off > src_len - sz) return -1;
            out_bufs[i].ptr = src + off;
            out_bufs[i].len = sz;
            off += sz;
            align = (align + sz) & 7u;
        } else {
            out_bufs[i].ptr = src + off;
            out_bufs[i].len = 0;
        }
    }
    return (int)n;
}

int fastrpc_iobuf_encode(const FastrpcIoBuf *bufs, uint32_t count,
                         uint8_t *dst, uint32_t dst_cap, uint32_t *out_len) {
    if (!dst || !out_len) return -1;
    uint32_t off = 0, align = 0;
    for (uint32_t i = 0; i < count; ++i) {
        const uint32_t sz = bufs[i].len;
        if (off + 4u > dst_cap) return -1;
        put32(dst + off, sz);
        off += 4u;
        align = (align + 4u) & 7u;
        if (align) {
            const uint32_t pad = 8u - align;
            if (off + pad > dst_cap) return -1;
            fr_memset(dst + off, 0, pad);
            off += pad;
            align = 0;
        }
        if (sz > dst_cap || off > dst_cap - sz) return -1;
        if (sz && bufs[i].ptr) fr_memcpy(dst + off, bufs[i].ptr, sz);
        else if (sz) fr_memset(dst + off, 0, sz);
        off += sz;
        align = (align + sz) & 7u;
    }
    *out_len = off;
    return 0;
}

/* ---- In-memory ustar + virtual /sys/devices/soc0 filesystem ---- */

static void fs_normalize(const char *in, char *out, uint32_t cap) {
    if (!cap) return;
    out[0] = 0;
    if (!in) return;
    uint32_t len = 0;
    uint32_t seg_starts[64];
    uint32_t depth = 0;
    uint32_t i = 0;
    while (in[i]) {
        while (in[i] == '/') ++i;
        if (!in[i]) break;
        const uint32_t s = i;
        while (in[i] && in[i] != '/') ++i;
        const uint32_t slen = i - s;
        if (slen == 1u && in[s] == '.') continue;
        if (slen == 2u && in[s] == '.' && in[s + 1] == '.') {
            if (depth > 0u) {
                len = seg_starts[--depth];
                if (len > 0u && out[len - 1u] == '/') --len;
                out[len] = 0;
            }
            continue;
        }
        const uint32_t sep = len > 0u ? 1u : 0u;
        if (len + sep + slen + 1u > cap) continue;
        if (depth < 64u) seg_starts[depth++] = len + sep;
        if (sep) out[len++] = '/';
        for (uint32_t k = 0; k < slen; ++k) out[len++] = in[s + k];
        out[len] = 0;
    }
}

static void fs_add_entry(ShengSensorsFs *fs, const char *raw_path, const uint8_t *data, uint32_t size, uint64_t mtime, uint8_t is_dir) {
    if (fs->count >= SHENG_FS_MAX_ENTRIES) return;
    char norm[SHENG_FS_PATH_CAP];
    fs_normalize(raw_path, norm, sizeof norm);
    if (!norm[0] || fr_contains(norm, "qsh_ble")) return;
    for (uint32_t i = 0; i < fs->count; ++i) {
        if (!fr_strcmp(fs->entries[i].path, norm)) return;
    }
    ShengFsEntry *e = &fs->entries[fs->count++];
    fr_memcpy(e->path, norm, fr_strlen(norm) + 1);
    e->data = data;
    e->size = size;
    e->mtime = mtime;
    e->is_dir = is_dir;
}

static int parse_octal64(const uint8_t *p, size_t n, uint64_t *out) {
    uint64_t v = 0;
    int seen = 0;
    for (size_t i = 0; i < n; ++i) {
        if (p[i] == 0 || p[i] == ' ') {
            if (seen) break;
            continue;
        }
        if (p[i] < '0' || p[i] > '7') return -1;
        seen = 1;
        v = (v << 3) | (uint64_t)(p[i] - '0');
    }
    *out = v;
    return 0;
}

static int parse_octal(const uint8_t *p, size_t n, uint32_t *out) {
    uint64_t v = 0;
    if (parse_octal64(p, n, &v) != 0) return -1;
    *out = (uint32_t)v;
    return 0;
}

static const struct { const char *path; const char *text; } kSoc0Files[] = {
    {"sys/devices/soc0/hw_platform", "MTP\n"},
    {"sys/devices/soc0/platform_subtype", "Unknown\n"},
    {"sys/devices/soc0/platform_subtype_id", "0\n"},
    {"sys/devices/soc0/platform_version", "65536\n"},
    {"sys/devices/soc0/soc_id", "536\n"},
    {"sys/devices/soc0/revision", "2.0\n"},
};

int fastrpc_fs_init(ShengSensorsFs *fs, const uint8_t *tar_data, uint32_t tar_size) {
    if (!fs) return -1;
    fr_memset(fs, 0, sizeof *fs);

    for (uint32_t i = 0; i < sizeof kSoc0Files / sizeof kSoc0Files[0]; ++i) {
        fs_add_entry(fs, kSoc0Files[i].path, (const uint8_t *)kSoc0Files[i].text,
                     (uint32_t)fr_strlen(kSoc0Files[i].text), 1230768000ULL, 0);
    }

    if (!tar_data || tar_size < 512u) return (int)fs->count;
    uint32_t off = 0;
    while (off + 512u <= tar_size) {
        const uint8_t *hdr = tar_data + off;
        int all_zero = 1;
        for (uint32_t k = 0; k < 512u; ++k) {
            if (hdr[k]) { all_zero = 0; break; }
        }
        if (all_zero) break;

        uint32_t size = 0;
        if (parse_octal(hdr + 124, 12, &size) != 0) return -1;
        uint64_t mtime = 0;
        if (parse_octal64(hdr + 136, 12, &mtime) != 0) mtime = 1230768000ULL;
        const uint8_t type = hdr[156];
        const uint32_t blocks = (size + 511u) / 512u;
        if (off + 512u + blocks * 512u > tar_size) return -1;

        char combined[SHENG_FS_PATH_CAP];
        uint32_t ci = 0;
        if (hdr[345]) {
            for (uint32_t i = 0; i < 155u && hdr[345 + i] && ci + 1 < sizeof combined; ++i)
                combined[ci++] = (char)hdr[345 + i];
            if (ci + 1 < sizeof combined) combined[ci++] = '/';
        }
        for (uint32_t i = 0; i < 100u && hdr[i] && ci + 1 < sizeof combined; ++i)
            combined[ci++] = (char)hdr[i];
        combined[ci] = 0;

        const uint8_t is_dir = (type == '5') ? 1u : 0u;
        if (type == 0 || type == '0' || type == '5') {
            fs_add_entry(fs, combined, tar_data + off + 512u, size, mtime, is_dir);
        }
        off += 512u + blocks * 512u;
    }
    return (int)fs->count;
}

static int fs_find_exact(const ShengSensorsFs *fs, const char *norm_path) {
    for (uint32_t i = 0; i < fs->count; ++i) {
        if (!fr_strcmp(fs->entries[i].path, norm_path)) return (int)i;
    }
    return -1;
}

static int fs_has_dir(const ShengSensorsFs *fs, const char *norm_path) {
    if (!norm_path[0]) return 1;
    const int idx = fs_find_exact(fs, norm_path);
    if (idx >= 0 && fs->entries[idx].is_dir) return 1;
    const size_t plen = fr_strlen(norm_path);
    for (uint32_t i = 0; i < fs->count; ++i) {
        if (!fr_strncmp(fs->entries[i].path, norm_path, plen) && fs->entries[i].path[plen] == '/') return 1;
    }
    return 0;
}

static void fs_alias(const char *norm, char *out, uint32_t cap) {
    static const char kPersist[] = "persist/";
    static const char kSysVendor[] = "system/vendor/";
    if (!fr_strncmp(norm, kPersist, sizeof kPersist - 1)) {
        const char *rest = norm + (sizeof kPersist - 1);
        static const char kRepl[] = "mnt/vendor/persist/";
        uint32_t rlen = (uint32_t)(sizeof kRepl - 1);
        uint32_t slen = (uint32_t)fr_strlen(rest);
        if (rlen + slen < cap) {
            fr_memcpy(out, kRepl, rlen);
            fr_memcpy(out + rlen, rest, slen + 1);
            return;
        }
    } else if (!fr_strncmp(norm, kSysVendor, sizeof kSysVendor - 1)) {
        const char *rest = norm + (sizeof kSysVendor - 1);
        static const char kRepl[] = "vendor/";
        uint32_t rlen = (uint32_t)(sizeof kRepl - 1);
        uint32_t slen = (uint32_t)fr_strlen(rest);
        if (rlen + slen < cap) {
            fr_memcpy(out, kRepl, rlen);
            fr_memcpy(out + rlen, rest, slen + 1);
            return;
        }
    }
    fr_memcpy(out, norm, fr_strlen(norm) + 1);
}

static int fs_resolve_file(const ShengSensorsFs *fs, const char *raw) {
    static const char *const kPrefixes[] = {
        "",
        "vendor/etc/sensors/",
        "vendor/etc/sensors/config/",
        "odm/etc/sensors/config/",
        "mnt/vendor/persist/sensors/registry/",
        "mnt/vendor/persist/sensors/registry/registry/",
        "sys/devices/soc0/",
    };
    char norm[SHENG_FS_PATH_CAP], aliased[SHENG_FS_PATH_CAP], cand[SHENG_FS_PATH_CAP];
    fs_normalize(raw, norm, sizeof norm);
    fs_alias(norm, aliased, sizeof aliased);
    for (uint32_t p = 0; p < sizeof kPrefixes / sizeof kPrefixes[0]; ++p) {
        const char *pfx = kPrefixes[p];
        const size_t plen = fr_strlen(pfx);
        const char *src = (p == 0) ? aliased : norm;
        const size_t slen = fr_strlen(src);
        if (plen + slen + 1u > sizeof cand) continue;
        fr_memcpy(cand, pfx, plen);
        fr_memcpy(cand + plen, src, slen + 1u);
        const int idx = fs_find_exact(fs, cand);
        if (idx >= 0 && !fs->entries[idx].is_dir) return idx;
    }
    return -1;
}

static int fs_alloc_slot(ShengSensorsFs *fs) {
    for (uint32_t i = 0; i < SHENG_FS_MAX_OPEN; ++i) {
        if (!fs->opens[i].used) return (int)i;
    }
    return -1;
}

static int valid_cstr(const FastrpcIoBuf *b) {
    return b->ptr && b->len > 0 && ((const char *)b->ptr)[b->len - 1] == 0;
}

/* ---- Reverse-tunnel service dispatcher ---- */

uint32_t fastrpc_reverse_dispatch(ShengSensorsFs *fs, uint32_t handle, uint32_t sc,
                                  const uint8_t *in_raw, uint32_t in_raw_len,
                                  uint8_t *scratch, uint32_t scratch_cap,
                                  uint8_t *reply_buf, uint32_t reply_cap, uint32_t *reply_len) {
    if (!fs || !scratch || !reply_buf || !reply_len) return FASTRPC_AEE_EFAILED;
    *reply_len = 0;

    FastrpcIoBuf in[FASTRPC_MAX_ARGS];
    const int n_in = fastrpc_iobuf_decode(in_raw, in_raw_len, sc, in, FASTRPC_MAX_ARGS);
    if (n_in < 0) {
        fs->unknown_calls++;
        fs_log(fs, "dec_err", NULL, sc);
        return FASTRPC_AEE_EBADPARM;
    }

    uint32_t method = FASTRPC_SCALARS_METHOD(sc);
    const uint32_t n_out = FASTRPC_SCALARS_OUTBUFS(sc);
    if (method >= 31u) {
        if (n_in < 1 || in[0].len < 4u) return FASTRPC_AEE_EBADPARM;
        method = get32(in[0].ptr);
    }

    uint8_t prim_out[128];
    FastrpcIoBuf out[4];
    uint32_t out_count = 0;
    uint32_t ret = FASTRPC_AEE_SUCCESS;

    if (handle == 0u) {
        /* remotectl (localctl): handle 0 open("apps_std") -> 1, close -> 0 */
        if (method == 0u && n_in >= 2 && in[0].len >= 8u && valid_cstr(&in[1]) && n_out >= 2) {
            const uint32_t err_cap = get32(in[0].ptr + 4);
            const char *name = (const char *)in[1].ptr;
            const uint32_t ecap = err_cap < scratch_cap ? err_cap : scratch_cap;
            fr_memset(scratch, 0, ecap);
            fr_memset(prim_out, 0, 8);
            if (!fr_strcmp(name, "apps_std")) {
                put32(prim_out, 1u);
                put32(prim_out + 4, 0u);
                fs_log(fs, "rctl+", name, 0);
            } else {
                put32(prim_out, 0u);
                put32(prim_out + 4, (uint32_t)-5);
                ret = (uint32_t)-5;
                fs_log(fs, "rctl-", name, 0);
            }
            out[0].ptr = prim_out; out[0].len = 8u;
            out[1].ptr = scratch;  out[1].len = ecap;
            out_count = 2u;
        } else if (method == 1u && n_in >= 1 && in[0].len >= 4u && n_out >= 2) {
            const uint32_t err_cap = get32(in[0].ptr);
            const uint32_t ecap = err_cap < scratch_cap ? err_cap : scratch_cap;
            fr_memset(scratch, 0, ecap);
            put32(prim_out, 0u);
            out[0].ptr = prim_out; out[0].len = 4u;
            out[1].ptr = scratch;  out[1].len = ecap;
            out_count = 2u;
        } else {
            fs->unknown_calls++;
            fs_log(fs, "h0_unk", NULL, method);
            return FASTRPC_AEE_EUNSUPPORTED;
        }
    } else if (handle == 1u) {
        /* apps_std */
        if (method == 2u && n_out == 0u) {
            /* fflush: AEE_SUCCESS, 0 outbufs (note: apps_std_fflush_def has 1 WORD in, 0 out in hexagonrpcd, or empty out) */
            ret = FASTRPC_AEE_SUCCESS;
        } else if (method == 2u && n_out == 1u) {
            put32(prim_out, 0u);
            out[0].ptr = prim_out; out[0].len = 4u;
            out_count = 1u;
        } else if (method == 3u && n_in >= 1 && in[0].len >= 4u) {
            /* fclose(u32 fd) */
            const uint32_t fd = get32(in[0].ptr);
            if (fd < SHENG_FS_MAX_OPEN && fs->opens[fd].used && !fs->opens[fd].is_dir) {
                fs->opens[fd].used = 0;
            } else {
                ret = FASTRPC_AEE_EFAILED;
            }
        } else if (method == 4u && n_in >= 1 && in[0].len >= 8u && n_out >= 2u) {
            /* fread(u32 fd, u32 buf_size) -> out[0]={written, is_eof}, out[1]=buf_size bytes */
            const uint32_t fd = get32(in[0].ptr);
            const uint32_t want = get32(in[0].ptr + 4);
            if (want > scratch_cap || fd >= SHENG_FS_MAX_OPEN || !fs->opens[fd].used || fs->opens[fd].is_dir) {
                return FASTRPC_AEE_EFAILED;
            }
            ShengFsOpen *op = &fs->opens[fd];
            const ShengFsEntry *ent = &fs->entries[op->entry_idx];
            const uint32_t rem = (!op->is_write && op->pos < ent->size) ? ent->size - op->pos : 0u;
            const uint32_t take = want < rem ? want : rem;
            fr_memset(scratch, 0, want);
            if (take && ent->data) fr_memcpy(scratch, ent->data + op->pos, take);
            op->pos += take;
            put32(prim_out, take);
            put32(prim_out + 4, take < want ? 1u : 0u);
            out[0].ptr = prim_out; out[0].len = 8u;
            out[1].ptr = scratch;  out[1].len = want;
            out_count = 2u;
        } else if (method == 5u && n_in >= 2 && in[0].len >= 8u && n_out >= 1u) {
            /* fwrite(u32 fd, u32 len, u8 buf[]) -> {written, is_eof} */
            const uint32_t fd = get32(in[0].ptr);
            const uint32_t want = get32(in[0].ptr + 4);
            if (want > in[1].len || fd >= SHENG_FS_MAX_OPEN || !fs->opens[fd].used || fs->opens[fd].is_dir || !fs->opens[fd].is_write) {
                return FASTRPC_AEE_EFAILED;
            }
            fs->opens[fd].pos += want;
            put32(prim_out, want);
            put32(prim_out + 4, 0u);
            out[0].ptr = prim_out; out[0].len = 8u;
            out_count = 1u;
        } else if (method == 8u && n_in >= 1 && in[0].len >= 4u && n_out >= 1u) {
            /* ftell(u32 fd) -> u32 pos */
            const uint32_t fd = get32(in[0].ptr);
            if (fd >= SHENG_FS_MAX_OPEN || !fs->opens[fd].used || fs->opens[fd].is_dir) {
                return FASTRPC_AEE_EFAILED;
            }
            put32(prim_out, fs->opens[fd].pos);
            out[0].ptr = prim_out; out[0].len = 4u;
            out_count = 1u;
        } else if (method == 9u && n_in >= 1 && in[0].len >= 12u) {
            /* fseek(u32 fd, i32 offset, u32 whence) */
            const uint32_t fd = get32(in[0].ptr);
            const int32_t off = (int32_t)get32(in[0].ptr + 4);
            const uint32_t whence = get32(in[0].ptr + 8);
            if (fd >= SHENG_FS_MAX_OPEN || !fs->opens[fd].used || fs->opens[fd].is_dir) {
                return FASTRPC_AEE_EFAILED;
            }
            ShengFsOpen *op = &fs->opens[fd];
            const int64_t size = op->is_write ? (int64_t)op->pos : (int64_t)fs->entries[op->entry_idx].size;
            int64_t base = 0;
            if (whence == 0u) base = 0;
            else if (whence == 1u) base = (int64_t)op->pos;
            else if (whence == 2u) base = size;
            else return FASTRPC_AEE_EBADPARM;
            const int64_t target = base + (int64_t)off;
            if (target < 0 || target > size) return FASTRPC_AEE_EFAILED;
            op->pos = (uint32_t)target;
        } else if (method == 10u && n_in >= 1 && in[0].len >= 4u && n_out >= 1u) {
            /* flen(u32 fd) -> u64 len */
            const uint32_t fd = get32(in[0].ptr);
            if (fd >= SHENG_FS_MAX_OPEN || !fs->opens[fd].used || fs->opens[fd].is_dir) {
                return FASTRPC_AEE_EFAILED;
            }
            const ShengFsOpen *op = &fs->opens[fd];
            const uint64_t fsz = op->is_write ? (uint64_t)op->pos : (uint64_t)fs->entries[op->entry_idx].size;
            put64(prim_out, fsz);
            out[0].ptr = prim_out; out[0].len = 8u;
            out_count = 1u;
        } else if (method == 11u && n_in >= 1 && in[0].len >= 4u) {
            /* rewind(u32 fd) */
            const uint32_t fd = get32(in[0].ptr);
            if (fd >= SHENG_FS_MAX_OPEN || !fs->opens[fd].used || fs->opens[fd].is_dir) {
                return FASTRPC_AEE_EFAILED;
            }
            fs->opens[fd].pos = 0u;
        } else if (method == 12u && n_in >= 1 && in[0].len >= 4u && n_out >= 1u) {
            /* feof(u32 fd) -> u32 eof */
            const uint32_t fd = get32(in[0].ptr);
            if (fd >= SHENG_FS_MAX_OPEN || !fs->opens[fd].used || fs->opens[fd].is_dir) {
                return FASTRPC_AEE_EFAILED;
            }
            const ShengFsOpen *op = &fs->opens[fd];
            const uint32_t eof = (!op->is_write && op->pos >= fs->entries[op->entry_idx].size) ? 1u : 0u;
            put32(prim_out, eof);
            out[0].ptr = prim_out; out[0].len = 4u;
            out_count = 1u;
        } else if (method == 13u && n_in >= 1 && in[0].len >= 4u && n_out >= 1u) {
            /* ferror(u32 fd) -> u32 0 */
            const uint32_t fd = get32(in[0].ptr);
            if (fd >= SHENG_FS_MAX_OPEN || !fs->opens[fd].used || fs->opens[fd].is_dir) {
                return FASTRPC_AEE_EFAILED;
            }
            put32(prim_out, 0u);
            out[0].ptr = prim_out; out[0].len = 4u;
            out_count = 1u;
        } else if ((method == 14u || method == 23u) && n_in >= 1 && in[0].len >= 4u && n_out == 0u) {
            /* clearerr(14) / fsync(23) */
            const uint32_t fd = get32(in[0].ptr);
            if (fd >= SHENG_FS_MAX_OPEN || !fs->opens[fd].used || fs->opens[fd].is_dir) {
                return FASTRPC_AEE_EFAILED;
            }
        } else if ((method == 19u && n_in >= 5 && valid_cstr(&in[3]) && valid_cstr(&in[4]) && n_out >= 1u) ||
                   (method == 0u && n_in >= 3 && valid_cstr(&in[1]) && valid_cstr(&in[2]) && n_out >= 1u)) {
            /* fopen_with_env (19) or fopen (0) */
            const char *name = (const char *)(method == 19u ? in[3].ptr : in[1].ptr);
            const char *mode = (const char *)(method == 19u ? in[4].ptr : in[2].ptr);
            if (mode[0] == 'w' || mode[0] == 'a') {
                const int slot = fs_alloc_slot(fs);
                if (slot < 0) return FASTRPC_AEE_ENOMEMORY;
                fr_memset(&fs->opens[slot], 0, sizeof fs->opens[slot]);
                fs->opens[slot].used = 1u;
                fs->opens[slot].is_write = 1u;
                fs->open_ok++;
                fs_log(fs, "openw", name, (uint32_t)slot);
                put32(prim_out, (uint32_t)slot);
                out[0].ptr = prim_out; out[0].len = 4u;
                out_count = 1u;
            } else {
                const int idx = fs_resolve_file(fs, name);
                if (idx < 0) {
                    fs->open_miss++;
                    fs_log(fs, "open-", name, 0);
                    return FASTRPC_AEE_EFAILED;
                }
                const int slot = fs_alloc_slot(fs);
                if (slot < 0) return FASTRPC_AEE_ENOMEMORY;
                fr_memset(&fs->opens[slot], 0, sizeof fs->opens[slot]);
                fs->opens[slot].used = 1u;
                fs->opens[slot].entry_idx = (uint32_t)idx;
                fs->open_ok++;
                fs_log(fs, "open+", name, (uint32_t)slot);
                put32(prim_out, (uint32_t)slot);
                out[0].ptr = prim_out; out[0].len = 4u;
                out_count = 1u;
            }
        } else if (method == 22u && n_in >= 2 && valid_cstr(&in[1]) && n_out >= 1u) {
            /* fileExists(path) -> u8 */
            const char *path = (const char *)in[1].ptr;
            char norm[SHENG_FS_PATH_CAP], aliased[SHENG_FS_PATH_CAP];
            fs_normalize(path, norm, sizeof norm);
            fs_alias(norm, aliased, sizeof aliased);
            prim_out[0] = (fs_resolve_file(fs, path) >= 0 || fs_has_dir(fs, aliased)) ? 1u : 0u;
            out[0].ptr = prim_out; out[0].len = 1u;
            out_count = 1u;
        } else if ((method == 24u || method == 29u || method == 30u) && n_in >= 2 && valid_cstr(&in[1]) && n_out == 0u) {
            /* fremove(24) / mkdir(29) / rmdir(30) */
            const char *tag = (method == 24u) ? "frem" : (method == 29u) ? "mkdir" : "rmdir";
            fs_log(fs, tag, (const char *)in[1].ptr, 0);
        } else if (method == 26u && n_in >= 2 && valid_cstr(&in[1]) && n_out >= 1u) {
            /* opendir(name) -> u64 dir_handle */
            char norm[SHENG_FS_PATH_CAP], aliased[SHENG_FS_PATH_CAP];
            fs_normalize((const char *)in[1].ptr, norm, sizeof norm);
            fs_alias(norm, aliased, sizeof aliased);
            fs->dir_calls++;
            if (!fs_has_dir(fs, aliased)) {
                fs_log(fs, "dir-", (const char *)in[1].ptr, 0);
                return FASTRPC_AEE_EFAILED;
            }
            const int slot = fs_alloc_slot(fs);
            if (slot < 0) return FASTRPC_AEE_ENOMEMORY;
            fr_memset(&fs->opens[slot], 0, sizeof fs->opens[slot]);
            fs->opens[slot].used = 1u;
            fs->opens[slot].is_dir = 1u;
            fr_memcpy(fs->opens[slot].dir_prefix, aliased, fr_strlen(aliased) + 1);
            fs_log(fs, "dir+", (const char *)in[1].ptr, (uint32_t)slot);
            put64(prim_out, (uint64_t)(uint32_t)slot);
            out[0].ptr = prim_out; out[0].len = 8u;
            out_count = 1u;
        } else if (method == 27u && n_in >= 1 && in[0].len >= 8u) {
            /* closedir(u64 dir) */
            const uint64_t d = get64(in[0].ptr);
            if (d < SHENG_FS_MAX_OPEN && fs->opens[d].used && fs->opens[d].is_dir) {
                fs->opens[d].used = 0;
            } else {
                ret = FASTRPC_AEE_EFAILED;
            }
        } else if (method == 28u && n_in >= 1 && in[0].len >= 8u && n_out >= 1u) {
            /* readdir(u64 dir) -> {u32 inode, char name[256], u32 is_eof} = 264 bytes */
            const uint64_t d = get64(in[0].ptr);
            if (d >= SHENG_FS_MAX_OPEN || !fs->opens[d].used || !fs->opens[d].is_dir) {
                return FASTRPC_AEE_EFAILED;
            }
            ShengFsOpen *op = &fs->opens[d];
            const size_t pfx_len = fr_strlen(op->dir_prefix);
            char found[256];
            found[0] = 0;
            while (op->pos < fs->count) {
                const ShengFsEntry *e = &fs->entries[op->pos++];
                const char *sub = NULL;
                if (pfx_len == 0) {
                    sub = e->path;
                } else if (!fr_strncmp(e->path, op->dir_prefix, pfx_len) && e->path[pfx_len] == '/') {
                    sub = e->path + pfx_len + 1;
                }
                if (!sub || !sub[0]) continue;
                uint32_t clen = 0;
                while (sub[clen] && sub[clen] != '/' && clen + 1 < sizeof found) {
                    found[clen] = sub[clen];
                    ++clen;
                }
                found[clen] = 0;
                /* Skip duplicate subdirectory names from deeper paths already emitted earlier. */
                int dup = 0;
                for (uint32_t prev = 0; prev + 1 < op->pos; ++prev) {
                    const ShengFsEntry *pe = &fs->entries[prev];
                    const char *psub = (pfx_len == 0) ? pe->path
                                     : (!fr_strncmp(pe->path, op->dir_prefix, pfx_len) && pe->path[pfx_len] == '/')
                                     ? pe->path + pfx_len + 1 : NULL;
                    if (!psub || !psub[0]) continue;
                    if (!fr_strncmp(psub, found, clen) && (psub[clen] == 0 || psub[clen] == '/')) {
                        dup = 1;
                        break;
                    }
                }
                if (!dup) break;
                found[0] = 0;
            }
            fr_memset(scratch, 0, 264u);
            put32(scratch, 0u);
            fr_memcpy(scratch + 4, found, fr_strlen(found));
            put32(scratch + 260, found[0] == 0 ? 1u : 0u);
            out[0].ptr = scratch; out[0].len = 264u;
            out_count = 1u;
        } else if (method == 31u && n_in >= 2 && valid_cstr(&in[1]) && n_out >= 1u) {
            /* stat(path) -> 96 bytes (13 OUT_BLOBs: tsz, dev, ino, mode(32), nlink(32), rdev, size, 3x timespec) */
            const char *path = (const char *)in[1].ptr;
            char norm[SHENG_FS_PATH_CAP], aliased[SHENG_FS_PATH_CAP];
            fs_normalize(path, norm, sizeof norm);
            fs_alias(norm, aliased, sizeof aliased);
            int idx = fs_resolve_file(fs, path);
            uint32_t mode = 0100644u, nlink = 1u;
            uint64_t size = 0, ino = 1, mtime = 1230768000ULL;
            if (idx >= 0) {
                ino = (uint64_t)(idx + 1);
                size = fs->entries[idx].size;
                mtime = fs->entries[idx].mtime ? fs->entries[idx].mtime : 1230768000ULL;
                fs->stat_ok++;
            } else if (fs_has_dir(fs, aliased)) {
                const int didx = fs_find_exact(fs, aliased);
                if (didx >= 0 && fs->entries[didx].mtime) mtime = fs->entries[didx].mtime;
                mode = 0040755u;
                nlink = 2u;
                ino = 0x1000ULL;
                fs->stat_ok++;
            } else {
                fs->stat_miss++;
                fs_log(fs, "stat-", path, 0);
                return FASTRPC_AEE_EFAILED;
            }
            fr_memset(scratch, 0, 96u);
            put64(scratch + 8, 1ULL);
            put64(scratch + 16, ino);
            put32(scratch + 24, mode);
            put32(scratch + 28, nlink);
            put64(scratch + 40, size);
            put64(scratch + 48, mtime);
            put64(scratch + 64, mtime);
            put64(scratch + 80, mtime);
            out[0].ptr = scratch; out[0].len = 96u;
            out_count = 1u;
        } else if (method == 32u && n_in >= 1 && in[0].len >= 8u && n_out == 0u) {
            /* ftrunc(u32 fd, u32 offset) */
            fs_log(fs, "ftrunc", NULL, get32(in[0].ptr));
        } else if (method == 33u && n_in >= 3 && valid_cstr(&in[1]) && valid_cstr(&in[2]) && n_out == 0u) {
            /* frename(oldpath, newpath) */
            fs_log(fs, "fren", (const char *)in[2].ptr, 0);
        } else {
            fs->unknown_calls++;
            fs_log(fs, "std_unk", NULL, method);
            return FASTRPC_AEE_EUNSUPPORTED;
        }
    } else {
        fs->unknown_calls++;
        fs_log(fs, "h_unk", NULL, (handle << 16) | method);
        return FASTRPC_AEE_EUNSUPPORTED;
    }

    if (out_count != n_out) {
        fs->unknown_calls++;
        fs_log(fs, "outcnt", NULL, (method << 8) | (n_out & 0xffu));
        return FASTRPC_AEE_EBADPARM;
    }
    if (out_count && fastrpc_iobuf_encode(out, out_count, reply_buf, reply_cap, reply_len) != 0) {
        return FASTRPC_AEE_ENOMEMORY;
    }
    return ret;
}
