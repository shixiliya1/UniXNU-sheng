// SPDX-License-Identifier: BSD-2-Clause-Patent
// Brings up the SM8550 ADSP Sensors Protection Domain (SENSORS_PD = 2) over GLINK channel "fastrpcglink-apps-dsp",
// serving Xiaomi Pad 6S Pro (/private/var/firmware/sensors.tar) configs and virtual /sys/devices/soc0 files through
// FastRPC reverse RPC (remotectl + apps_std) so the DSP starts QRTR service 0x190 (SNS_CLIENT_SVC).
#include <IOKit/IOLib.h>
#include <IOKit/IODeviceMemory.h>
#include <kern/thread.h>
#include <kern/clock.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <string.h>
#include "AppsSmmuLock.h"
extern "C" {
#include "ShengAdsp.h"
#include "ShengFastRpc.h"
#include "SmmuBypass.h"
#include "TouchBoard.h"
}

extern "C" ShengAdspChannel *sheng_adsp_channel(const char *, uint32_t, uint32_t, int, const ShengAdspClient *, void *) __attribute__((weak_import));
extern "C" int sheng_adsp_send(ShengAdspChannel *, const void *, uint32_t) __attribute__((weak_import));
extern "C" int sheng_fw_open(const char *, void **, uint64_t *) __attribute__((weak_import));
extern "C" int sheng_fw_read(void *, uint64_t, void *, size_t) __attribute__((weak_import));
extern "C" void sheng_fw_close(void *) __attribute__((weak_import));
extern "C" volatile int native_gpu_addon_stage;

namespace {
constexpr uint64_t kDefaultPa = 0xd1000000ULL;
constexpr uint32_t kDmaBytes = 256u * 1024u;
constexpr uint32_t kTarMaxBytes = 2u * 1024u * 1024u;
constexpr uint32_t kMaxReplyBytes = 64u * 1024u;
constexpr uint32_t kMaxScratchBytes = 32u * 1024u;
constexpr uint32_t kListenerInCap = 32u * 1024u;
constexpr uint32_t kMaxListenerInBytes = 64u * 1024u;
constexpr uint32_t kHandshakeTimeoutMs = 5000u;

struct Window {
    IOMemoryMap *map;
    volatile uint8_t *va;
};

bool mapWindow(Window &w, uint64_t base, uint64_t size, IOOptionBits cache = kIOMapInhibitCache) {
    IODeviceMemory *memory = IODeviceMemory::withRange(base, size);
    w.map = memory ? memory->map(kIOMapAnywhere | cache) : nullptr;
    if (memory) memory->release();
    w.va = w.map ? reinterpret_cast<volatile uint8_t *>(w.map->getVirtualAddress()) : nullptr;
    return w.va != nullptr;
}

uint32_t smmuRd(void *ctx, unsigned off) {
    return *reinterpret_cast<volatile uint32_t *>(reinterpret_cast<uintptr_t>(ctx) + off);
}

void smmuWr(void *ctx, unsigned off, uint32_t value) {
    *reinterpret_cast<volatile uint32_t *>(reinterpret_cast<uintptr_t>(ctx) + off) = value;
    __asm__ volatile("dsb sy" ::: "memory");
}

#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
enum Stage : int32_t {
    StInit = 1,
    StWaitTar = 2,
    StTarLoaded = 3,
    StWaitGlink = 4,
    StSmmuReady = 5,
    StAttached = 6,
    StListenerReg = 7,
    StListening = 8,
};

struct DiagStats {
    int32_t stage;
    int32_t error;
    uint32_t tar_bytes;
    uint32_t fs_entries;
    uint32_t sid;
    int32_t smmu_res;
    uint32_t calls_sent;
    uint32_t rsps_rx;
    uint32_t reverse_reqs;
    int32_t last_retval;
    uint32_t open_ok;
    uint32_t open_miss;
    uint32_t stat_ok;
    uint32_t stat_miss;
    uint32_t dir_calls;
    uint32_t unk_calls;
    uint32_t last_hdl;
    uint32_t last_sc;
    uint32_t last_in_len;
    uint32_t last_out_len;
    uint32_t last_ret;
};

DiagStats gStats;
IOLock *gLock;
ShengAdspChannel *gChannel;
volatile uint32_t gEventPending;
volatile uint32_t gLinkUp;

uint64_t gWaitCtx;
volatile uint32_t gRspDone;
int32_t gRspRetval;

ShengSensorsFs *gFs;

Window gSmmuW, gDmaW;
uint64_t gDspAddr;
uint8_t *gDmaVa;
uint32_t gSeq = 1;

void signalEvent(uint32_t bits) {
    __atomic_fetch_or(&gEventPending, bits, __ATOMIC_RELEASE);
    thread_wakeup((event_t)&gEventPending);
}

void waitEvent(uint32_t ms) {
    if (__atomic_exchange_n(&gEventPending, 0u, __ATOMIC_ACQ_REL)) return;
    assert_wait_timeout((event_t)&gEventPending, THREAD_UNINT, ms, kMillisecondScale);
    if (__atomic_exchange_n(&gEventPending, 0u, __ATOMIC_ACQ_REL)) {
        clear_wait(current_thread(), THREAD_AWAKENED);
        return;
    }
    thread_block(THREAD_CONTINUE_NULL);
    __atomic_exchange_n(&gEventPending, 0u, __ATOMIC_ACQ_REL);
}

void glinkState(void *, int up) {
    __atomic_store_n(&gLinkUp, up ? 1u : 0u, __ATOMIC_RELEASE);
    signalEvent(1u);
}

void glinkReceive(void *, const uint8_t *data, uint32_t length) {
    if (!data || length < sizeof(FastrpcInvokeRsp)) return;
    FastrpcInvokeRsp rsp;
    memcpy(&rsp, data, sizeof rsp);
    if (rsp.ctx == FASTRPC_DSP_PD_NOTIFY_CTX) return;
    if (gLock) IOLockLock(gLock);
    gStats.rsps_rx++;
    if (rsp.ctx == gWaitCtx && !gRspDone) {
        gRspRetval = rsp.retval;
        __atomic_store_n(&gRspDone, 1u, __ATOMIC_RELEASE);
    }
    if (gLock) IOLockUnlock(gLock);
    signalEvent(2u);
}

bool setupSmmuAndDma(uint64_t pa, uint32_t sid) {
    if (!mapWindow(gDmaW, pa, kDmaBytes, kIOMapWriteCombineCache)) return false;
    gDmaVa = const_cast<uint8_t *>(reinterpret_cast<volatile uint8_t *>(gDmaW.va));
    memset(gDmaVa, 0, kDmaBytes);
    __asm__ volatile("dsb sy" ::: "memory");

    if (sid > 0) {
        if (!mapWindow(gSmmuW, TB_APPS_SMMU_BASE, TB_APPS_SMMU_SIZE)) return false;
        struct smmu_io io = {reinterpret_cast<void *>(const_cast<uint8_t *>(gSmmuW.va)), smmuRd, smmuWr};
        AppsSmmuLock smmuGuard;
        if (!smmuGuard.ready()) return false;
        const uint16_t streams[3] = {
            (uint16_t)(0x1000u | (sid & 0x1fu)),
            (uint16_t)(0x1080u | (sid & 0x1fu)),
            (uint16_t)(0x1060u | (sid & 0x1fu)),
        };
        int32_t mask = 0;
        for (unsigned i = 0; i < 3; ++i) {
            struct smmu_plan plan = smmu_plan_bypass(&io, streams[i], pa, kDmaBytes);
            const char *err = plan.error ? plan.error : smmu_configure_bypass(&io, &plan, streams[i]);
            if (!err) mask |= (int32_t)(1u << i);
        }
        IOLockLock(gLock);
        gStats.smmu_res = mask;
        IOLockUnlock(gLock);
        if ((mask & 1) == 0) return false;
    } else {
        IOLockLock(gLock);
        gStats.smmu_res = 0x100;
        IOLockUnlock(gLock);
    }
    gDspAddr = pa | ((uint64_t)sid << 32);
    return true;
}

int rpcInvoke(int32_t client_id, uint32_t handle, uint32_t sc, const FastrpcArg *args, uint32_t arg_count,
              uint32_t *out_offs, uint32_t timeout_ms, int32_t *retval_out) {
    if (!gChannel || !__atomic_load_n(&gLinkUp, __ATOMIC_ACQUIRE)) return -ENOTCONN;
    const uint64_t ctx_id = ((uint64_t)(gSeq++) << 16) | ((uint64_t)1u << 8) | FASTRPC_SENSORS_PD;
    FastrpcMsg msg = {};
    if (fastrpc_pack_invoke(gDmaVa, kDmaBytes, gDspAddr, client_id, 1, ctx_id, handle, sc, args, arg_count, &msg, out_offs) != 0)
        return -EINVAL;
    __asm__ volatile("dsb sy" ::: "memory");

    IOLockLock(gLock);
    gWaitCtx = ctx_id;
    gStats.calls_sent++;
    __atomic_store_n(&gRspDone, 0u, __ATOMIC_RELEASE);
    IOLockUnlock(gLock);

    const int qrc = sheng_adsp_send(gChannel, &msg, sizeof msg);
    if (qrc != 0) return -EIO;

    uint64_t deadline = 0;
    if (timeout_ms) {
        uint64_t delta = 0;
        nanoseconds_to_absolutetime((uint64_t)timeout_ms * NSEC_PER_MSEC, &delta);
        deadline = mach_absolute_time() + delta;
    }

    for (;;) {
        if (__atomic_load_n(&gRspDone, __ATOMIC_ACQUIRE)) break;
        if (!__atomic_load_n(&gLinkUp, __ATOMIC_ACQUIRE)) return -ECONNRESET;
        uint32_t wait_ms = 1000u;
        if (timeout_ms) {
            const uint64_t now = mach_absolute_time();
            if (now >= deadline) return -ETIMEDOUT;
            uint64_t rem_ns = 0;
            absolutetime_to_nanoseconds(deadline - now, &rem_ns);
            const uint32_t rem_ms = (uint32_t)(rem_ns / NSEC_PER_MSEC) + 1u;
            if (rem_ms < wait_ms) wait_ms = rem_ms;
        }
        waitEvent(wait_ms);
    }

    __asm__ volatile("dmb sy" ::: "memory");
    IOLockLock(gLock);
    const int32_t rv = gRspRetval;
    gStats.last_retval = rv;
    IOLockUnlock(gLock);
    if (retval_out) *retval_out = rv;
    return 0;
}

bool loadSensorsTar(const char *path) {
    if (!sheng_fw_open || !sheng_fw_read || !sheng_fw_close) return false;
    for (;;) {
        if (__atomic_load_n(&native_gpu_addon_stage, __ATOMIC_ACQUIRE) < 1) {
            IOLockLock(gLock);
            gStats.error = -EAGAIN;
            IOLockUnlock(gLock);
            IOSleep(1000);
            continue;
        }
        void *h = nullptr;
        uint64_t sz = 0;
        const int rc = sheng_fw_open(path, &h, &sz);
        if (rc == 0) {
            if (sz > kTarMaxBytes) {
                sheng_fw_close(h);
                IOLockLock(gLock);
                gStats.stage = -StTarLoaded;
                gStats.error = -E2BIG;
                IOLockUnlock(gLock);
                return false;
            }
            uint8_t *buf = static_cast<uint8_t *>(IOMallocData((vm_size_t)sz));
            if (!buf) {
                sheng_fw_close(h);
                return false;
            }
            const int rrc = sheng_fw_read(h, 0, buf, (size_t)sz);
            sheng_fw_close(h);
            if (rrc == 0) {
                ShengSensorsFs *fs = static_cast<ShengSensorsFs *>(IOMallocData(sizeof(ShengSensorsFs)));
                if (!fs) {
                    IOFreeData(buf, (vm_size_t)sz);
                    IOLockLock(gLock);
                    gStats.stage = -StTarLoaded;
                    gStats.error = -ENOMEM;
                    IOLockUnlock(gLock);
                    return false;
                }
                const int cnt = fastrpc_fs_init(fs, buf, (uint32_t)sz);
                if (cnt > 0) {
                    IOLockLock(gLock);
                    gFs = fs;
                    gStats.tar_bytes = (uint32_t)sz;
                    gStats.fs_entries = (uint32_t)cnt;
                    gStats.stage = StTarLoaded;
                    gStats.error = 0;
                    IOLockUnlock(gLock);
                    return true;
                }
                IOFreeData(fs, sizeof(ShengSensorsFs));
            }
            IOFreeData(buf, (vm_size_t)sz);
            IOLockLock(gLock);
            gStats.stage = -StTarLoaded;
            gStats.error = rrc ? -rrc : -EFTYPE;
            IOLockUnlock(gLock);
            return false;
        }
        IOLockLock(gLock);
        gStats.error = -rc;
        IOLockUnlock(gLock);
        IOSleep(3000);
    }
}

void sensorsPdThread(void *, wait_result_t) {
    uint32_t sid = 3u;
    uint64_t pa = kDefaultPa;
    PE_parse_boot_argn("fastrpc-sid", &sid, sizeof sid);
    PE_parse_boot_argn("fastrpc-pa", &pa, sizeof pa);
    if ((pa & 0xfffULL) || pa + kDmaBytes > 0x100000000ULL) {
        IOLockLock(gLock);
        gStats.stage = -StInit;
        gStats.error = -EINVAL;
        IOLockUnlock(gLock);
        return;
    }

    IOLockLock(gLock);
    gStats.sid = sid;
    gStats.stage = StWaitGlink;
    IOLockUnlock(gLock);

    while (!__atomic_load_n(&gLinkUp, __ATOMIC_ACQUIRE)) waitEvent(2000u);

    IOLockLock(gLock);
    gStats.stage = StWaitTar;
    gStats.error = -EAGAIN;
    IOLockUnlock(gLock);

    /* Never touch VFS/vnode_open before /Data and GPU addon overlays are mounted (see VideoProbe/WifiFirmware). */
    while (__atomic_load_n(&native_gpu_addon_stage, __ATOMIC_ACQUIRE) < 1) {
        IOSleep(1000);
    }
    IOSleep(3000);

    if (!loadSensorsTar("/private/var/firmware/sensors.tar")) return;

    if (!setupSmmuAndDma(pa, sid)) {
        IOLockLock(gLock);
        gStats.stage = -StSmmuReady;
        gStats.error = -EIO;
        IOLockUnlock(gLock);
        return;
    }
    IOLockLock(gLock);
    gStats.stage = StSmmuReady;
    IOLockUnlock(gLock);

    uint32_t offs[FASTRPC_MAX_ARGS] = {};
    int32_t rv = 0;
    const int32_t cid = 1;

    /* 1. Attach to SENSORS_PD (2): kernel=1 -> msg.client_id=0, payload client_id=1 */
    const FastrpcArg attach_args[1] = {{&cid, sizeof cid}};
    int rc = rpcInvoke(0, FASTRPC_INIT_HANDLE, FASTRPC_SCALARS(FASTRPC_RMID_INIT_ATTACH, 1u, 0u),
                       attach_args, 1u, offs, kHandshakeTimeoutMs, &rv);
    if (rc || rv) {
        IOLockLock(gLock);
        gStats.stage = -StAttached;
        gStats.error = rc ? rc : rv;
        IOLockUnlock(gLock);
        return;
    }
    IOLockLock(gLock);
    gStats.stage = StAttached;
    IOLockUnlock(gLock);

    /* 2. Open "adsp_default_listener" via remotectl (handle 0, method 0) and register (method 0) */
    static const char kDefListener[] = "adsp_default_listener";
    const uint32_t open_prim[2] = {(uint32_t)sizeof kDefListener, 256u};
    const FastrpcArg open_args[4] = {
        {open_prim, sizeof open_prim},
        {kDefListener, (uint32_t)sizeof kDefListener},
        {nullptr, 8u},
        {nullptr, 256u},
    };
    rc = rpcInvoke(cid, FASTRPC_REMOTECTL_HANDLE, FASTRPC_SCALARS(0u, 2u, 2u), open_args, 4u, offs, kHandshakeTimeoutMs, &rv);
    uint32_t lhdl = 0, open_err = 0;
    if (!rc && !rv) {
        memcpy(&lhdl, gDmaVa + offs[2], sizeof lhdl);
        memcpy(&open_err, gDmaVa + offs[2] + 4, sizeof open_err);
    }
    if (rc || rv || open_err) {
        IOLockLock(gLock);
        gStats.stage = -StListenerReg;
        gStats.error = rc ? rc : (rv ? rv : (int32_t)open_err);
        IOLockUnlock(gLock);
        return;
    }

    rc = rpcInvoke(cid, lhdl, FASTRPC_SCALARS(0u, 0u, 0u), nullptr, 0u, offs, kHandshakeTimeoutMs, &rv);
    if (rc || rv) {
        IOLockLock(gLock);
        gStats.stage = -StListenerReg;
        gStats.error = rc ? rc : rv;
        IOLockUnlock(gLock);
        return;
    }

    const uint32_t close_prim[2] = {lhdl, 256u};
    const FastrpcArg close_args[3] = {
        {close_prim, sizeof close_prim},
        {nullptr, 4u},
        {nullptr, 256u},
    };
    (void)rpcInvoke(cid, FASTRPC_REMOTECTL_HANDLE, FASTRPC_SCALARS(1u, 1u, 2u), close_args, 3u, offs, kHandshakeTimeoutMs, &rv);

    IOLockLock(gLock);
    gStats.stage = StListenerReg;
    IOLockUnlock(gLock);

    /* 3. adsp_listener_init2 (handle 3, method 3, 0 in, 0 out) */
    rc = rpcInvoke(cid, FASTRPC_ADSP_LISTENER_HANDLE, FASTRPC_SCALARS(3u, 0u, 0u), nullptr, 0u, offs, kHandshakeTimeoutMs, &rv);
    if (rc || rv) {
        IOLockLock(gLock);
        gStats.stage = -StListening;
        gStats.error = rc ? rc : rv;
        IOLockUnlock(gLock);
        return;
    }

    uint8_t *reply_buf = static_cast<uint8_t *>(IOMallocData(kMaxReplyBytes));
    uint8_t *scratch = static_cast<uint8_t *>(IOMallocData(kMaxScratchBytes));
    uint8_t *in_copy = static_cast<uint8_t *>(IOMallocData(kMaxListenerInBytes));
    if (!reply_buf || !scratch || !in_copy) {
        if (reply_buf) IOFreeData(reply_buf, kMaxReplyBytes);
        if (scratch) IOFreeData(scratch, kMaxScratchBytes);
        if (in_copy) IOFreeData(in_copy, kMaxListenerInBytes);
        return;
    }

    IOLockLock(gLock);
    gStats.stage = StListening;
    IOLockUnlock(gLock);

    uint32_t ret_rctx = 0, ret_res = 0xffffffffu, ret_len = 0;
    for (;;) {
        if (ret_res != 0u) ret_len = 0u;
        const uint32_t next_prim[4] = {ret_rctx, ret_res, ret_len, kListenerInCap};
        const FastrpcArg next_args[4] = {
            {next_prim, sizeof next_prim},
            {ret_len ? reply_buf : nullptr, ret_len},
            {nullptr, 16u},
            {nullptr, kListenerInCap},
        };
        rc = rpcInvoke(cid, FASTRPC_ADSP_LISTENER_HANDLE, FASTRPC_SCALARS(4u, 2u, 2u), next_args, 4u, offs, 0u, &rv);
        if (rc == 0 && rv != 0 && static_cast<uint32_t>(rv) != 0x8000040du) {
            const uint32_t retry_prim[4] = {ret_rctx, static_cast<uint32_t>(rv), 0u, kListenerInCap};
            const FastrpcArg retry_args[4] = {
                {retry_prim, sizeof retry_prim},
                {nullptr, 0u},
                {nullptr, 16u},
                {nullptr, kListenerInCap},
            };
            rc = rpcInvoke(cid, FASTRPC_ADSP_LISTENER_HANDLE, FASTRPC_SCALARS(4u, 2u, 2u), retry_args, 4u, offs, 0u, &rv);
        }
        if (rc || rv) {
            IOLockLock(gLock);
            gStats.stage = -StListening;
            gStats.error = rc ? rc : rv;
            IOLockUnlock(gLock);
            break;
        }
        uint32_t hdr_out[4] = {};
        memcpy(hdr_out, gDmaVa + offs[2], sizeof hdr_out);
        const uint32_t req_rctx = hdr_out[0];
        const uint32_t req_hdl = hdr_out[1];
        const uint32_t req_sc = hdr_out[2];
        const uint32_t req_len = hdr_out[3];
        uint32_t in_len = req_len <= kMaxListenerInBytes ? req_len : kMaxListenerInBytes;
        const uint32_t head_len = in_len <= kListenerInCap ? in_len : kListenerInCap;
        if (head_len) memcpy(in_copy, gDmaVa + offs[3], head_len);
        if (req_len > kListenerInCap && req_len <= kMaxListenerInBytes) {
            const uint32_t need = req_len - kListenerInCap;
            const uint32_t get_prim[3] = {req_rctx, kListenerInCap, need};
            const FastrpcArg get_args[3] = {
                {get_prim, sizeof get_prim},
                {nullptr, 4u},
                {nullptr, need},
            };
            uint32_t get_offs[FASTRPC_MAX_ARGS] = {};
            int32_t get_rv = 0;
            const int get_rc = rpcInvoke(cid, FASTRPC_ADSP_LISTENER_HANDLE, FASTRPC_SCALARS(5u, 1u, 2u),
                                         get_args, 3u, get_offs, kHandshakeTimeoutMs, &get_rv);
            if (!get_rc && !get_rv) {
                memcpy(in_copy + kListenerInCap, gDmaVa + get_offs[2], need);
            } else {
                in_len = kListenerInCap;
            }
        }

        uint32_t out_len = 0;
        const uint32_t res = fastrpc_reverse_dispatch(gFs, req_hdl, req_sc, in_copy, in_len,
                                                      scratch, kMaxScratchBytes, reply_buf, kMaxReplyBytes, &out_len);
        ret_rctx = req_rctx;
        ret_res = res;
        ret_len = out_len;

        IOLockLock(gLock);
        gStats.reverse_reqs++;
        gStats.open_ok = gFs->open_ok;
        gStats.open_miss = gFs->open_miss;
        gStats.stat_ok = gFs->stat_ok;
        gStats.stat_miss = gFs->stat_miss;
        gStats.dir_calls = gFs->dir_calls;
        gStats.unk_calls = gFs->unknown_calls;
        gStats.last_hdl = req_hdl;
        gStats.last_sc = req_sc;
        gStats.last_in_len = req_len;
        gStats.last_out_len = out_len;
        gStats.last_ret = res;
        IOLockUnlock(gLock);
    }

    IOFreeData(reply_buf, kMaxReplyBytes);
    IOFreeData(scratch, kMaxScratchBytes);
    IOFreeData(in_copy, kMaxListenerInBytes);
}
#endif
}  // namespace

extern "C" void sheng_sensors_start(void) {
#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
    uint32_t enabled = 1u;
    PE_parse_boot_argn("fastrpc", &enabled, sizeof enabled);
    if (!enabled || !sheng_adsp_channel || gLock) return;
    gLock = IOLockAlloc();
    if (!gLock) return;
    gStats.stage = StInit;
    static const ShengAdspClient client = {glinkState, glinkReceive};
    gChannel = sheng_adsp_channel("fastrpcglink-apps-dsp", 256u, 8u, 0, &client, nullptr);
    if (!gChannel) {
        gStats.stage = -StInit;
        gStats.error = -ENOMEM;
        return;
    }
    thread_t thread = nullptr;
    if (kernel_thread_start(sensorsPdThread, nullptr, &thread) != KERN_SUCCESS) {
        gStats.stage = -StInit;
        gStats.error = -ENOMEM;
        return;
    }
    thread_deallocate(thread);
#endif
}

extern "C" size_t sheng_fastrpc_diag_text(char *out, size_t capacity) {
    if (!out || !capacity) return 0;
#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
    if (!gLock) return 0;
    DiagStats s = {};
    char log_copy[SHENG_FS_LOG_CAP];
    char tail_copy[SHENG_FS_TAIL_CAP];
    log_copy[0] = 0;
    tail_copy[0] = 0;
    IOLockLock(gLock);
    s = gStats;
    if (gFs) {
        memcpy(log_copy, gFs->log, sizeof log_copy);
        log_copy[sizeof log_copy - 1] = 0;
        memcpy(tail_copy, gFs->tail_log, sizeof tail_copy);
        tail_copy[sizeof tail_copy - 1] = 0;
    }
    IOLockUnlock(gLock);
    int n = snprintf(out, capacity,
                     "fastrpc: st=%d err=%d tar=%u entries=%u sid=%u smmu=%x tx=%u rx=%u req=%u rv=%d open=%u/%u stat=%u/%u dir=%u unk=%u last=%x:%x/%u/%u/%x\n",
                     s.stage, s.error, s.tar_bytes, s.fs_entries, s.sid, (unsigned)s.smmu_res,
                     s.calls_sent, s.rsps_rx, s.reverse_reqs, s.last_retval,
                     s.open_ok, s.open_miss, s.stat_ok, s.stat_miss, s.dir_calls, s.unk_calls,
                     s.last_hdl, s.last_sc, s.last_in_len, s.last_out_len, s.last_ret);
    if (n <= 0) return 0;
    size_t at = (size_t)n < capacity ? (size_t)n : capacity - 1;
    if (log_copy[0] && capacity - at > 16) {
        int m = snprintf(out + at, capacity - at, "fastrpc-log: %s\n", log_copy);
        if (m > 0) at += (size_t)m < capacity - at ? (size_t)m : capacity - at - 1;
    }
    if (tail_copy[0] && capacity - at > 16) {
        int m = snprintf(out + at, capacity - at, "fastrpc-tail: %s\n", tail_copy);
        if (m > 0) at += (size_t)m < capacity - at ? (size_t)m : capacity - at - 1;
    }
    return at;
#else
    (void)out; (void)capacity;
    return 0;
#endif
}
