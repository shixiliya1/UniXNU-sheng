/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SHENG_ALS_HID_MIN_ASYNC_GAP_NS     500000000ULL
#define SHENG_ALS_HID_BRIGHTEN_DEBOUNCE_NS 1200000000ULL
#define SHENG_ALS_HID_DARKEN_DEBOUNCE_NS   2500000000ULL
#define SHENG_ALS_HID_ABS_DEADBAND_MLUX    5000U
#define SHENG_ALS_HID_REL_DEADBAND_PCT     12U

typedef struct {
    uint32_t last_sent_mlux;
    uint32_t last_sent_lux;
    uint64_t last_dispatch_ns;
    uint64_t pending_since_ns;
    int8_t pending_dir;
    bool has_sent;
} ShengAlsHidPolicy;

typedef struct {
    bool should_dispatch;
    uint32_t dispatch_lux;
    uint32_t next_timeout_ms;
} ShengAlsHidDecision;

static inline void sheng_als_hid_policy_reset(ShengAlsHidPolicy *p) {
    if (!p) return;
    p->last_sent_mlux = 0u;
    p->last_sent_lux = 0u;
    p->last_dispatch_ns = 0ull;
    p->pending_since_ns = 0ull;
    p->pending_dir = 0;
    p->has_sent = false;
}

static inline bool sheng_als_hid_exceeds_deadband(uint32_t sent_mlux, uint32_t cur_mlux, int8_t *dir_out) {
    if (cur_mlux == 0u && sent_mlux >= 2000u) {
        if (dir_out) *dir_out = -1;
        return true;
    }
    const uint64_t rel = ((uint64_t)sent_mlux * SHENG_ALS_HID_REL_DEADBAND_PCT) / 100ULL;
    const uint32_t thresh = rel > SHENG_ALS_HID_ABS_DEADBAND_MLUX
        ? (uint32_t)rel
        : SHENG_ALS_HID_ABS_DEADBAND_MLUX;
    if (cur_mlux > sent_mlux && (cur_mlux - sent_mlux) >= thresh) {
        if (dir_out) *dir_out = 1;
        return true;
    }
    if (sent_mlux > cur_mlux && (sent_mlux - cur_mlux) >= thresh) {
        if (dir_out) *dir_out = -1;
        return true;
    }
    if (dir_out) *dir_out = 0;
    return false;
}

static inline ShengAlsHidDecision sheng_als_hid_policy_eval(
    ShengAlsHidPolicy *p,
    uint32_t cur_mlux,
    uint64_t now_ns,
    uint32_t report_interval_us,
    bool client_active,
    bool force_sync) {
    const uint32_t dispatch_lux = (cur_mlux + 500u) / 1000u;
    ShengAlsHidDecision out = {false, dispatch_lux, 0u};
    if (!p || !client_active || report_interval_us == 0u) {
        if (p) {
            p->pending_since_ns = 0ull;
            p->pending_dir = 0;
        }
        return out;
    }
    if (!p->has_sent || force_sync) {
        p->last_sent_mlux = cur_mlux;
        p->last_sent_lux = dispatch_lux;
        p->last_dispatch_ns = now_ns;
        p->pending_since_ns = 0ull;
        p->pending_dir = 0;
        p->has_sent = true;
        out.should_dispatch = true;
        return out;
    }

    int8_t dir = 0;
    if (!sheng_als_hid_exceeds_deadband(p->last_sent_mlux, cur_mlux, &dir) ||
        dispatch_lux == p->last_sent_lux) {
        p->pending_since_ns = 0ull;
        p->pending_dir = 0;
        return out;
    }

    if (p->pending_dir != dir) {
        p->pending_dir = dir;
        p->pending_since_ns = now_ns;
    }

    const uint64_t debounce_ns = (dir > 0)
        ? SHENG_ALS_HID_BRIGHTEN_DEBOUNCE_NS
        : SHENG_ALS_HID_DARKEN_DEBOUNCE_NS;
    const uint64_t debounce_ready = p->pending_since_ns + debounce_ns;

    uint64_t min_gap_ns = (uint64_t)report_interval_us * 1000ULL;
    if (min_gap_ns < SHENG_ALS_HID_MIN_ASYNC_GAP_NS) min_gap_ns = SHENG_ALS_HID_MIN_ASYNC_GAP_NS;
    const uint64_t gap_ready = (p->last_dispatch_ns != 0ULL) ? (p->last_dispatch_ns + min_gap_ns) : now_ns;
    const uint64_t ready_ns = debounce_ready > gap_ready ? debounce_ready : gap_ready;

    if (now_ns < ready_ns) {
        uint64_t rem_ms = (ready_ns - now_ns + 999999ULL) / 1000000ULL;
        if (rem_ms < 1ULL) rem_ms = 1ULL;
        if (rem_ms > 10000ULL) rem_ms = 10000ULL;
        out.next_timeout_ms = (uint32_t)rem_ms;
        return out;
    }

    p->last_sent_mlux = cur_mlux;
    p->last_sent_lux = dispatch_lux;
    p->last_dispatch_ns = now_ns;
    p->pending_since_ns = 0ull;
    p->pending_dir = 0;
    p->has_sent = true;
    out.should_dispatch = true;
    return out;
}

#ifdef __cplusplus
}
#endif
