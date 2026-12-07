// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host tests for ShengFastRpc.c: FastRPC invoke DMA packing, iobuffer encode/decode, in-memory ustar + virtual soc0 FS,
// and remotectl / apps_std reverse-tunnel dispatch.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../ShengFastRpc.h"

static unsigned checks;
#define CHECK(x) do {if (!(x)) {fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); exit(1);} ++checks;} while (0)

static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
static uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32); }
static void wr32(uint8_t *p, uint32_t v) { for (unsigned i = 0; i < 4; ++i) p[i] = (uint8_t)(v >> (8 * i)); }
static void wr64(uint8_t *p, uint64_t v) { wr32(p, (uint32_t)v); wr32(p + 4, (uint32_t)(v >> 32)); }

static uint8_t gDmaPool[64 * 1024 + 4096];

static void test_pack_invoke(void) {
    uint8_t *dma = (uint8_t *)(((uintptr_t)gDmaPool + 4095u) & ~(uintptr_t)4095u);
    const uint64_t dsp_addr = (3ULL << 32) | 0xd1000000ULL;
    const uint32_t cid = 1;
    const char name[] = "adsp_default_listener";
    const uint32_t open_prim[2] = {(uint32_t)sizeof name, 256u};
    const FastrpcArg args[4] = {
        {open_prim, sizeof open_prim},
        {name, (uint32_t)sizeof name},
        {NULL, 8u},
        {NULL, 256u},
    };
    uint32_t offs[4] = {0};
    FastrpcMsg msg = {0};
    CHECK(fastrpc_pack_invoke(dma, 64 * 1024u, dsp_addr, (int32_t)cid, 42, 0x10202ULL,
                              FASTRPC_REMOTECTL_HANDLE, FASTRPC_SCALARS(0, 2, 2), args, 4, &msg, offs) == 0);
    CHECK(msg.client_id == 1 && msg.tid == 42 && msg.ctx == 0x10202ULL && msg.handle == 0);
    CHECK(msg.sc == FASTRPC_SCALARS(0, 2, 2) && msg.addr == dsp_addr && msg.size == 4096u);
    /* metalen = 40*4 + 128 + 256 + 4 = 548 -> aligned 128 => 640 */
    CHECK(offs[0] == 640u && offs[1] == 768u && offs[2] == 896u && offs[3] == 1024u);
    CHECK(rd64(dma + 0) == (uint64_t)(uintptr_t)(dma + 640u) && rd64(dma + 8) == 8u);
    CHECK(!memcmp(dma + 768u, name, sizeof name));
    /* Wire phy page at rpra(64) + list(32) = 96 */
    CHECK(rd64(dma + 96) == dsp_addr && rd64(dma + 104) == 4096u);
    /* Page alignment guards */
    CHECK(fastrpc_pack_invoke(dma + 4, 4096u, dsp_addr, 0, 1, 2, 1, 0, NULL, 0, &msg, NULL) == -1);
    CHECK(fastrpc_pack_invoke(dma, 4096u, dsp_addr + 4, 0, 1, 2, 1, 0, NULL, 0, &msg, NULL) == -1);
    (void)cid;
}

static void test_iobuf_codec(void) {
    /* Encode odd-length buffers and verify decode recovers exact slices */
    const uint8_t b0[5] = {1, 2, 3, 4, 5};
    const uint8_t b1[3] = {0xaa, 0xbb, 0xcc};
    const uint8_t b2[1] = {0x7f};
    const FastrpcIoBuf in_views[3] = {{b0, sizeof b0}, {b1, sizeof b1}, {b2, sizeof b2}};
    uint8_t wire[128] = {0};
    uint32_t wire_len = 0;
    CHECK(fastrpc_iobuf_encode(in_views, 3, wire, sizeof wire, &wire_len) == 0);
    /* i=0: len(4)->align+4=8, payload(5)->off=13; i=1: len(4)->off=17, align 7 (pad 1)->18, payload(3)->21; i=2: len(4)->25(align 1)->pad 7->32, payload(1)->33 */
    CHECK(wire_len == 33u);
    FastrpcIoBuf dec[4];
    CHECK(fastrpc_iobuf_decode(wire, wire_len, FASTRPC_SCALARS(0, 3, 0), dec, 4) == 3);
    CHECK(dec[0].len == 5 && !memcmp(dec[0].ptr, b0, 5));
    CHECK(dec[1].len == 3 && !memcmp(dec[1].ptr, b1, 3));
    CHECK(dec[2].len == 1 && !memcmp(dec[2].ptr, b2, 1));
    /* Zero-length buffer should not skip alignment */
    const FastrpcIoBuf empty_view[2] = {{NULL, 0}, {b1, 3}};
    CHECK(fastrpc_iobuf_encode(empty_view, 2, wire, sizeof wire, &wire_len) == 0);
    CHECK(fastrpc_iobuf_decode(wire, wire_len, FASTRPC_SCALARS(0, 2, 0), dec, 4) == 2);
    CHECK(dec[0].len == 0 && dec[1].len == 3 && !memcmp(dec[1].ptr, b1, 3));
}

static uint32_t build_ustar_entry(uint8_t *dst, const char *name, const char *content, uint64_t mtime, uint8_t type) {
    uint8_t *hdr = dst;
    memset(hdr, 0, 512);
    memcpy(hdr, name, strlen(name));
    const uint32_t sz = content ? (uint32_t)strlen(content) : 0u;
    snprintf((char *)hdr + 124, 12, "%011o", sz);
    snprintf((char *)hdr + 136, 12, "%011llo", (unsigned long long)mtime);
    hdr[156] = type;
    memcpy(hdr + 257, "ustar", 6);
    memset(hdr + 148, ' ', 8);
    unsigned sum = 0;
    for (unsigned i = 0; i < 512; ++i) sum += hdr[i];
    snprintf((char *)hdr + 148, 8, "%06o ", sum);
    uint32_t blocks = (sz + 511u) / 512u;
    if (sz) {
        memset(dst + 512u, 0, blocks * 512u);
        memcpy(dst + 512u, content, sz);
    }
    return 512u + blocks * 512u;
}

static uint32_t encode_call(const FastrpcIoBuf *args, uint32_t count, uint8_t *dst, uint32_t cap) {
    uint32_t len = 0;
    CHECK(fastrpc_iobuf_encode(args, count, dst, cap, &len) == 0);
    return len;
}

static void test_fs_and_dispatch(const uint8_t *real_tar, uint32_t real_tar_sz) {
    static ShengSensorsFs fs;
    static uint8_t tar[8192];
    uint32_t off = 0;
    off += build_ustar_entry(tar + off, "vendor/etc/sensors/sns_reg_config", "version=14\n", 1230768000ULL, '0');
    off += build_ustar_entry(tar + off, "odm/etc/sensors/config/", NULL, 1230768000ULL, '5');
    off += build_ustar_entry(tar + off, "odm/etc/sensors/config/sm8550_stk3bcx_0.json", "{\"ok\":1}\n", 1230768000ULL, '0');
    off += build_ustar_entry(tar + off, "mnt/vendor/persist/sensors/registry/sns_reg_version", "version=14\n", 42ULL, '0');
    off += build_ustar_entry(tar + off, "mnt/vendor/persist/sensors/registry/registry/stk3bcx_0", "reg", 1796573042ULL, '0');
    memset(tar + off, 0, 1024);
    off += 1024;

    const int n = fastrpc_fs_init(&fs, tar, off);
    CHECK(n >= 10);

    uint8_t req[1024], scratch[4096], rep[4096];
    uint32_t rep_len = 0;
    FastrpcIoBuf rep_views[4];

    /* 1. remotectl_open("apps_std") -> handle 1 */
    uint8_t prim[16];
    wr32(prim, 9); wr32(prim + 4, 256);
    const FastrpcIoBuf ropen[2] = {{prim, 8}, {(const uint8_t *)"apps_std", 9}};
    uint32_t req_len = encode_call(ropen, 2, req, sizeof req);
    CHECK(fastrpc_reverse_dispatch(&fs, 0, FASTRPC_SCALARS(0, 2, 2), req, req_len, scratch, sizeof scratch, rep, sizeof rep, &rep_len) == 0);
    CHECK(fastrpc_iobuf_decode(rep, rep_len, FASTRPC_SCALARS(0, 2, 0), rep_views, 4) == 2);
    CHECK(rd32(rep_views[0].ptr) == 1 && rd32(rep_views[0].ptr + 4) == 0);

    /* 2. apps_std_fopen_with_env("/sys/devices/soc0/soc_id", "r") -> "536\n" */
    const char env[] = "ADSP_LIBRARY_PATH", delim[] = ";", socpath[] = "/sys/devices/soc0/soc_id", rmode[] = "r";
    wr32(prim, sizeof env); wr32(prim + 4, sizeof delim); wr32(prim + 8, sizeof socpath); wr32(prim + 12, sizeof rmode);
    const FastrpcIoBuf fopen_soc[5] = {{prim, 16}, {(const uint8_t *)env, sizeof env}, {(const uint8_t *)delim, sizeof delim},
                                       {(const uint8_t *)socpath, sizeof socpath}, {(const uint8_t *)rmode, sizeof rmode}};
    req_len = encode_call(fopen_soc, 5, req, sizeof req);
    CHECK(fastrpc_reverse_dispatch(&fs, 1, FASTRPC_SCALARS(19, 5, 1), req, req_len, scratch, sizeof scratch, rep, sizeof rep, &rep_len) == 0);
    CHECK(fastrpc_iobuf_decode(rep, rep_len, FASTRPC_SCALARS(0, 1, 0), rep_views, 4) == 1);
    const uint32_t fd = rd32(rep_views[0].ptr);

    /* 3. fread(fd, 16) -> "536\n", is_eof=1 */
    wr32(prim, fd); wr32(prim + 4, 16);
    const FastrpcIoBuf fread_arg[1] = {{prim, 8}};
    req_len = encode_call(fread_arg, 1, req, sizeof req);
    CHECK(fastrpc_reverse_dispatch(&fs, 1, FASTRPC_SCALARS(4, 1, 2), req, req_len, scratch, sizeof scratch, rep, sizeof rep, &rep_len) == 0);
    CHECK(fastrpc_iobuf_decode(rep, rep_len, FASTRPC_SCALARS(0, 2, 0), rep_views, 4) == 2);
    CHECK(rd32(rep_views[0].ptr) == 4 && rd32(rep_views[0].ptr + 4) == 1 && rep_views[1].len == 16);
    CHECK(!memcmp(rep_views[1].ptr, "536\n", 4));

    /* 4. fclose(fd) */
    wr32(prim, fd);
    const FastrpcIoBuf fclose_arg[1] = {{prim, 4}};
    req_len = encode_call(fclose_arg, 1, req, sizeof req);
    CHECK(fastrpc_reverse_dispatch(&fs, 1, FASTRPC_SCALARS(3, 1, 0), req, req_len, scratch, sizeof scratch, rep, sizeof rep, &rep_len) == 0);
    CHECK(rep_len == 0);

    /* 5. stat("/persist/sensors/registry/registry/stk3bcx_0") alias via method=31 extended ID */
    const char persist_path[] = "/persist/sensors/registry/registry/stk3bcx_0";
    wr32(prim, 31u); wr32(prim + 4, sizeof persist_path);
    const FastrpcIoBuf stat_arg[2] = {{prim, 8}, {(const uint8_t *)persist_path, sizeof persist_path}};
    req_len = encode_call(stat_arg, 2, req, sizeof req);
    CHECK(fastrpc_reverse_dispatch(&fs, 1, FASTRPC_SCALARS(31, 2, 1), req, req_len, scratch, sizeof scratch, rep, sizeof rep, &rep_len) == 0);
    CHECK(fastrpc_iobuf_decode(rep, rep_len, FASTRPC_SCALARS(0, 1, 0), rep_views, 4) == 1 && rep_views[0].len == 96);
    CHECK(rd32(rep_views[0].ptr + 24) == 0100644u && rd64(rep_views[0].ptr + 40) == 3ULL && rd64(rep_views[0].ptr + 64) == 1796573042ULL);

    /* 5b. stat with .. traversal: "/mnt/vendor/persist/sensors/registry/registry/../sns_reg_version" */
    const char dotdot_path[] = "/mnt/vendor/persist/sensors/registry/registry/../sns_reg_version";
    wr32(prim, 31u); wr32(prim + 4, sizeof dotdot_path);
    const FastrpcIoBuf stat_dd[2] = {{prim, 8}, {(const uint8_t *)dotdot_path, sizeof dotdot_path}};
    req_len = encode_call(stat_dd, 2, req, sizeof req);
    CHECK(fastrpc_reverse_dispatch(&fs, 1, FASTRPC_SCALARS(31, 2, 1), req, req_len, scratch, sizeof scratch, rep, sizeof rep, &rep_len) == 0);
    CHECK(fastrpc_iobuf_decode(rep, rep_len, FASTRPC_SCALARS(0, 1, 0), rep_views, 4) == 1 && rep_views[0].len == 96);
    CHECK(rd64(rep_views[0].ptr + 40) == 11ULL && rd64(rep_views[0].ptr + 64) == 42ULL);

    /* 6. opendir("/odm/etc/sensors/config") + readdir -> "sm8550_stk3bcx_0.json", then EOF */
    const char dirp[] = "/odm/etc/sensors/config";
    wr32(prim, sizeof dirp);
    const FastrpcIoBuf opendir_arg[2] = {{prim, 4}, {(const uint8_t *)dirp, sizeof dirp}};
    req_len = encode_call(opendir_arg, 2, req, sizeof req);
    CHECK(fastrpc_reverse_dispatch(&fs, 1, FASTRPC_SCALARS(26, 2, 1), req, req_len, scratch, sizeof scratch, rep, sizeof rep, &rep_len) == 0);
    CHECK(fastrpc_iobuf_decode(rep, rep_len, FASTRPC_SCALARS(0, 1, 0), rep_views, 4) == 1 && rep_views[0].len == 8);
    const uint64_t dh = rd64(rep_views[0].ptr);

    wr64(prim, dh);
    const FastrpcIoBuf readdir_arg[1] = {{prim, 8}};
    req_len = encode_call(readdir_arg, 1, req, sizeof req);
    CHECK(fastrpc_reverse_dispatch(&fs, 1, FASTRPC_SCALARS(28, 1, 1), req, req_len, scratch, sizeof scratch, rep, sizeof rep, &rep_len) == 0);
    CHECK(fastrpc_iobuf_decode(rep, rep_len, FASTRPC_SCALARS(0, 1, 0), rep_views, 4) == 1 && rep_views[0].len == 264);
    CHECK(strcmp((const char *)rep_views[0].ptr + 4, "sm8550_stk3bcx_0.json") == 0 && rd32(rep_views[0].ptr + 260) == 0);

    CHECK(fastrpc_reverse_dispatch(&fs, 1, FASTRPC_SCALARS(28, 1, 1), req, req_len, scratch, sizeof scratch, rep, sizeof rep, &rep_len) == 0);
    CHECK(fastrpc_iobuf_decode(rep, rep_len, FASTRPC_SCALARS(0, 1, 0), rep_views, 4) == 1);
    CHECK(rep_views[0].ptr[4] == 0 && rd32(rep_views[0].ptr + 260) == 1);

    CHECK(fastrpc_reverse_dispatch(&fs, 1, FASTRPC_SCALARS(27, 1, 0), req, req_len, scratch, sizeof scratch, rep, sizeof rep, &rep_len) == 0);

    if (real_tar && real_tar_sz) {
        const int rn = fastrpc_fs_init(&fs, real_tar, real_tar_sz);
        CHECK(rn == 283);
        const char real_cfg[] = "/odm/etc/sensors/config/sm8550_stk3bcx_0.json";
        wr32(prim, 31u); wr32(prim + 4, sizeof real_cfg);
        const FastrpcIoBuf s2[2] = {{prim, 8}, {(const uint8_t *)real_cfg, sizeof real_cfg}};
        req_len = encode_call(s2, 2, req, sizeof req);
        CHECK(fastrpc_reverse_dispatch(&fs, 1, FASTRPC_SCALARS(31, 2, 1), req, req_len, scratch, sizeof scratch, rep, sizeof rep, &rep_len) == 0);
        CHECK(fastrpc_iobuf_decode(rep, rep_len, FASTRPC_SCALARS(0, 1, 0), rep_views, 4) == 1);
        CHECK(rd64(rep_views[0].ptr + 40) == 8343ULL && rd64(rep_views[0].ptr + 64) == 1230768000ULL);
    }
}

int main(int argc, char **argv) {
    uint8_t *real_tar = NULL;
    uint32_t real_sz = 0;
    if (argc > 1) {
        FILE *f = fopen(argv[1], "rb");
        if (f) {
            fseek(f, 0, SEEK_END);
            long l = ftell(f);
            fseek(f, 0, SEEK_SET);
            if (l > 0) {
                real_tar = (uint8_t *)malloc((size_t)l);
                real_sz = (uint32_t)fread(real_tar, 1, (size_t)l, f);
            }
            fclose(f);
        }
    }
    test_pack_invoke();
    test_iobuf_codec();
    test_fs_and_dispatch(real_tar, real_sz);
    free(real_tar);
    printf("PASS fastrpc host: %u checks\n", checks);
    return 0;
}
