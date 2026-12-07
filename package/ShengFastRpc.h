/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Pure-C Qualcomm FastRPC wire codec, reverse-tunnel iobuffer codec, in-memory POSIX ustar + virtual soc0 filesystem, and
 * remotectl / apps_std dispatcher for SM8550 ADSP sensorspd. Zero dynamic allocation inside packet codecs so host tests and
 * freestanding kernel code share identical logic. */
#ifndef SHENG_FASTRPC_H
#define SHENG_FASTRPC_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define FASTRPC_INIT_HANDLE 1u
#define FASTRPC_REMOTECTL_HANDLE 0u
#define FASTRPC_ADSP_LISTENER_HANDLE 3u
#define FASTRPC_SENSORS_PD 2u
#define FASTRPC_DSP_PD_NOTIFY_CTX 0xABCDABCDULL

#define FASTRPC_RMID_INIT_ATTACH 0u
#define FASTRPC_RMID_INIT_RELEASE 1u

#define FASTRPC_AEE_SUCCESS 0u
#define FASTRPC_AEE_EFAILED 1u
#define FASTRPC_AEE_ENOMEMORY 2u
#define FASTRPC_AEE_EBADPARM 14u
#define FASTRPC_AEE_EUNSUPPORTED 20u

#define FASTRPC_SCALARS(method, inbufs, outbufs) \
    ((((uint32_t)(method) & 0x1fu) << 24) | (((uint32_t)(inbufs) & 0xffu) << 16) | (((uint32_t)(outbufs) & 0xffu) << 8))
#define FASTRPC_SCALARS_METHOD(sc) (((uint32_t)(sc) >> 24) & 0x1fu)
#define FASTRPC_SCALARS_INBUFS(sc) (((uint32_t)(sc) >> 16) & 0xffu)
#define FASTRPC_SCALARS_OUTBUFS(sc) (((uint32_t)(sc) >> 8) & 0xffu)
#define FASTRPC_SCALARS_INHANDLES(sc) (((uint32_t)(sc) >> 4) & 0x0fu)
#define FASTRPC_SCALARS_OUTHANDLES(sc) ((uint32_t)(sc) & 0x0fu)

#define FASTRPC_MAX_ARGS 8u
#define FASTRPC_MAX_FDLIST 16u
#define FASTRPC_MAX_CRCLIST 64u
#define FASTRPC_ALIGN 128u
#define FASTRPC_PAGE_SIZE 4096u

#define SHENG_FS_MAX_ENTRIES 512u
#define SHENG_FS_PATH_CAP 128u
#define SHENG_FS_MAX_OPEN 32u
#define SHENG_FS_LOG_CAP 512u
#define SHENG_FS_TAIL_CAP 384u

/* GLINK wire messages on "fastrpcglink-apps-dsp" (40-byte request, 16-byte response). */
typedef struct {
    int32_t client_id;
    int32_t tid;
    uint64_t ctx;
    uint32_t handle;
    uint32_t sc;
    uint64_t addr;
    uint64_t size;
} FastrpcMsg;

typedef struct {
    uint64_t ctx;
    int32_t retval;
    uint32_t reserved;
} FastrpcInvokeRsp;

typedef struct {
    const void *ptr;
    uint32_t len;
} FastrpcArg;

typedef struct {
    const uint8_t *ptr;
    uint32_t len;
} FastrpcIoBuf;

typedef struct {
    char path[SHENG_FS_PATH_CAP];
    const uint8_t *data;
    uint32_t size;
    uint64_t mtime;
    uint8_t is_dir;
} ShengFsEntry;

typedef struct {
    uint8_t used;
    uint8_t is_dir;
    uint8_t is_write;
    uint32_t entry_idx;
    uint32_t pos;
    char dir_prefix[SHENG_FS_PATH_CAP];
    char last_child[256];
} ShengFsOpen;

typedef struct {
    ShengFsEntry entries[SHENG_FS_MAX_ENTRIES];
    uint32_t count;
    ShengFsOpen opens[SHENG_FS_MAX_OPEN];
    uint32_t open_ok;
    uint32_t open_miss;
    uint32_t stat_ok;
    uint32_t stat_miss;
    uint32_t dir_calls;
    uint32_t unknown_calls;
    char log[SHENG_FS_LOG_CAP];
    uint32_t log_len;
    char tail_log[SHENG_FS_TAIL_CAP];
    uint32_t tail_len;
} ShengSensorsFs;

/* Packs a FastRPC invoke into dma_va (page-aligned, dma_cap bytes, DSP-visible base dsp_addr).
 * out_offs[i] (may be NULL) receives the byte offset inside dma_va for outbuf arguments (i >= inbufs).
 * Returns 0 on success, -1 on overflow or bad arguments. */
int fastrpc_pack_invoke(uint8_t *dma_va, uint32_t dma_cap, uint64_t dsp_addr,
                        int32_t client_id, int32_t tid, uint64_t ctx_id,
                        uint32_t handle, uint32_t sc,
                        const FastrpcArg *args, uint32_t arg_count,
                        FastrpcMsg *msg_out, uint32_t *out_offs);

/* Decodes INBUFS of a reverse-tunnel invoke from the DSP into zero-copy views into src.
 * Returns number of decoded input buffers, or -1 if truncated/malformed. */
int fastrpc_iobuf_decode(const uint8_t *src, uint32_t src_len, uint32_t sc,
                         FastrpcIoBuf *out_bufs, uint32_t max_bufs);

/* Encodes OUTBUFS returned by a reverse-tunnel service into dst (same alignment rules as hexagonrpcd/iobuffer.c).
 * Returns 0 on success, -1 if dst_cap is insufficient. */
int fastrpc_iobuf_encode(const FastrpcIoBuf *bufs, uint32_t count,
                         uint8_t *dst, uint32_t dst_cap, uint32_t *out_len);

/* Parses an uncompressed POSIX ustar archive (tar_data keeps being referenced read-only) and injects virtual /sys/devices/soc0 nodes.
 * Returns number of parsed entries, or -1 if malformed. */
int fastrpc_fs_init(ShengSensorsFs *fs, const uint8_t *tar_data, uint32_t tar_size);

/* Dispatches one decoded reverse-tunnel invocation (remotectl on handle 0, apps_std on handle 1),
 * serializes the response outbufs into reply_buf (reply_len bytes), and returns the FastRPC AEE result word. */
uint32_t fastrpc_reverse_dispatch(ShengSensorsFs *fs, uint32_t handle, uint32_t sc,
                                  const uint8_t *in_raw, uint32_t in_raw_len,
                                  uint8_t *scratch, uint32_t scratch_cap,
                                  uint8_t *reply_buf, uint32_t reply_cap, uint32_t *reply_len);

#ifdef __cplusplus
}
#endif
#endif
