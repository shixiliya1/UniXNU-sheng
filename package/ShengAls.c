/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Kernel QRTR/QMI 0x190 (SNS_CLIENT_SVC) Protobuf client for ADSP ambient_light (ALS).
 * Pure freestanding C11, zero dynamic allocation, zero FPU/NEON instructions. */
#include "ShengAls.h"

extern void sheng_backlight_als_sample(uint32_t milli_lux) __attribute__((weak_import));
extern void sheng_als_hid_sample(uint32_t milli_lux) __attribute__((weak_import));

static ShengAlsState gAls;
static volatile uint32_t gAlsSuspended = 0u;

static uint16_t als_le16(const uint8_t *p) { return (uint16_t)(p[0] | ((uint16_t)p[1] << 8)); }
static uint32_t als_le32(const uint8_t *p) { return (uint32_t)als_le16(p) | ((uint32_t)als_le16(p + 2) << 16); }
static uint64_t als_le64(const uint8_t *p) { return (uint64_t)als_le32(p) | ((uint64_t)als_le32(p + 4) << 32); }

static void als_put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void als_put32(uint8_t *p, uint32_t v) {
    als_put16(p, (uint16_t)v);
    als_put16(p + 2, (uint16_t)(v >> 16));
}
static void als_put64(uint8_t *p, uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8u * i));
}

static uint32_t pb_varint_len(uint64_t v) {
    uint32_t n = 1;
    while (v >= 0x80u) { v >>= 7; ++n; }
    return n;
}

static uint32_t pb_put_varint(uint8_t *out, uint32_t at, uint32_t cap, uint64_t v) {
    do {
        if (at >= cap) return 0;
        uint8_t b = (uint8_t)(v & 0x7fu);
        v >>= 7;
        if (v) b |= 0x80u;
        out[at++] = b;
    } while (v);
    return at;
}

static int pb_read_varint(const uint8_t *buf, uint32_t len, uint32_t *pos, uint64_t *val) {
    uint64_t v = 0;
    uint32_t shift = 0;
    while (*pos < len && shift < 64u) {
        const uint8_t b = buf[(*pos)++];
        v |= (uint64_t)(b & 0x7fu) << shift;
        if (!(b & 0x80u)) { *val = v; return 1; }
        shift += 7u;
    }
    return 0;
}

static int pb_skip_field(const uint8_t *buf, uint32_t len, uint32_t *pos, uint32_t wt) {
    uint64_t v = 0;
    switch (wt) {
    case 0:
        return pb_read_varint(buf, len, pos, &v);
    case 1:
        if (len - *pos < 8u) return 0;
        *pos += 8u;
        return 1;
    case 2:
        if (!pb_read_varint(buf, len, pos, &v)) return 0;
        if (v > (uint64_t)(len - *pos)) return 0;
        *pos += (uint32_t)v;
        return 1;
    case 5:
        if (len - *pos < 4u) return 0;
        *pos += 4u;
        return 1;
    default:
        return 0;
    }
}

static uint32_t build_client_req_qmi(uint8_t *out, uint32_t cap, uint16_t txn, uint64_t suid_lo, uint64_t suid_hi,
                                     uint32_t msg_id, const uint8_t *inner, uint32_t inner_len) {
    if (!out || cap < QCOM_QMI_HEADER + 5u) return 0;
    uint8_t pb[256];
    uint32_t p = 0;

    /* Field 1: suid (sns_std_suid), len 18 */
    pb[p++] = 0x0au;
    pb[p++] = 18u;
    pb[p++] = 0x09u;
    als_put64(pb + p, suid_lo);
    p += 8u;
    pb[p++] = 0x11u;
    als_put64(pb + p, suid_hi);
    p += 8u;

    /* Field 2: msg_id (required fixed32 = 2, tag 0x15 + 4-byte LE) */
    pb[p++] = 0x15u;
    als_put32(pb + p, msg_id);
    p += 4u;

    /* Field 3: susp_config { client_proc_type=1 (APSS), delivery_type=1 (NO_WAKEUP) } */
    if (p + 6u > sizeof pb) return 0;
    pb[p++] = 0x1au;
    pb[p++] = 4u;
    pb[p++] = 0x08u;
    pb[p++] = 1u;
    pb[p++] = 0x10u;
    pb[p++] = SHENG_ALS_DELIVERY_NO_WAKEUP;

    /* Field 4: request (sns_std_request) */
    if (inner_len == 0u || !inner) {
        if (p + 2u > sizeof pb) return 0;
        pb[p++] = 0x22u;
        pb[p++] = 0u;
    } else {
        const uint32_t inner_vlen = pb_varint_len(inner_len);
        const uint32_t std_req_len = 1u + inner_vlen + inner_len;
        if (p + 1u + pb_varint_len(std_req_len) + std_req_len > sizeof pb) return 0;
        pb[p++] = 0x22u;
        p = pb_put_varint(pb, p, sizeof pb, std_req_len);
        pb[p++] = 0x12u; /* sns_std_request.payload (field 2, bytes) */
        p = pb_put_varint(pb, p, sizeof pb, inner_len);
        for (uint32_t i = 0; i < inner_len; ++i) pb[p++] = inner[i];
    }

    const uint32_t tlv_len = 2u + p;
    const uint32_t msg_len = 3u + tlv_len;
    const uint32_t total = QCOM_QMI_HEADER + msg_len;
    if (total > cap) return 0;

    out[0] = QCOM_QMI_REQUEST;
    als_put16(out + 1, txn);
    als_put16(out + 3, SHENG_ALS_QMI_REQ);
    als_put16(out + 5, (uint16_t)msg_len);
    out[7] = 0x01u;
    als_put16(out + 8, (uint16_t)tlv_len);
    als_put16(out + 10, (uint16_t)p);
    for (uint32_t i = 0; i < p; ++i) out[12u + i] = pb[i];
    return total;
}

uint32_t sheng_als_build_suid_req(uint8_t *out, uint32_t cap, uint16_t txn) {
    /* sns_suid_req: field 1 data_type="ambient_light" (13), field 2 register_updates=1, field 3 default_only=1 */
    static const uint8_t kSuidReq[] = {
        0x0au, 13u, 'a', 'm', 'b', 'i', 'e', 'n', 't', '_', 'l', 'i', 'g', 'h', 't',
        0x10u, 1u,
        0x18u, 1u,
    };
    return build_client_req_qmi(out, cap, txn, SHENG_ALS_SUID_LOOKUP, SHENG_ALS_SUID_LOOKUP,
                                SHENG_ALS_MSG_SUID_REQ, kSuidReq, (uint32_t)sizeof kSuidReq);
}

uint32_t sheng_als_build_sub_req(uint8_t *out, uint32_t cap, uint16_t txn, uint64_t suid_lo, uint64_t suid_hi, int streaming_1hz) {
    if (streaming_1hz) {
        /* sns_std_sensor_config: field 1 sample_rate (fixed32 float) = 1.0f (0x3f800000) */
        static const uint8_t kStreamCfg[] = {0x0du, 0x00u, 0x00u, 0x80u, 0x3fu};
        return build_client_req_qmi(out, cap, txn, suid_lo, suid_hi, SHENG_ALS_MSG_SENSOR_CFG,
                                    kStreamCfg, (uint32_t)sizeof kStreamCfg);
    }
    return build_client_req_qmi(out, cap, txn, suid_lo, suid_hi, SHENG_ALS_MSG_ON_CHANGE, NULL, 0u);
}

int sheng_als_f32_to_millilux(uint32_t bits, uint32_t *out_millilux) {
    if (!out_millilux) return 0;
    const uint32_t sign = bits >> 31;
    const uint32_t exp = (bits >> 23) & 0xffu;
    const uint32_t frac = bits & 0x7fffffu;
    if (exp == 0xffu) return 0; /* NaN or Inf */
    if (exp == 0u && frac == 0u) { *out_millilux = 0u; return 1; }
    if (sign) return 0; /* negative value invalid for lux */

    const uint32_t mant = exp ? ((1u << 23) | frac) : frac;
    const int shift = (exp ? (int)exp : 1) - 150; /* value_millilux = mant * 1000 * 2^shift */
    const uint64_t num = (uint64_t)mant * 1000ULL;
    uint64_t val = 0;

    if (shift >= 0) {
        if (shift >= 30) { *out_millilux = SHENG_ALS_MAX_MILLILUX; return 1; }
        val = num << (unsigned)shift;
    } else {
        const unsigned rshift = (unsigned)(-shift);
        if (rshift >= 40u) { *out_millilux = 0u; return 1; }
        val = (num + (1ULL << (rshift - 1u))) >> rshift;
    }
    *out_millilux = val > SHENG_ALS_MAX_MILLILUX ? SHENG_ALS_MAX_MILLILUX : (uint32_t)val;
    return 1;
}

uint32_t sheng_als_nits_for_millilux(uint32_t milli_lux) {
    static const struct { uint32_t mlux; uint32_t nits; } kCurve[] = {
        {      0u,  18u},
        {   5000u,  45u},
        {  30000u,  95u},
        { 100000u, 155u},
        { 300000u, 230u},
        {1000000u, 335u},
        {3000000u, 425u},
        {8000000u, 500u},
    };
    const unsigned count = (unsigned)(sizeof kCurve / sizeof kCurve[0]);
    if (milli_lux >= kCurve[count - 1u].mlux) return kCurve[count - 1u].nits;
    for (unsigned i = 0; i + 1u < count; ++i) {
        if (milli_lux <= kCurve[i + 1u].mlux) {
            const uint32_t x0 = kCurve[i].mlux, x1 = kCurve[i + 1u].mlux;
            const uint32_t y0 = kCurve[i].nits, y1 = kCurve[i + 1u].nits;
            const uint64_t span = (uint64_t)(x1 - x0);
            const uint64_t num = (uint64_t)(milli_lux - x0) * (uint64_t)(y1 - y0) + span / 2ULL;
            return y0 + (uint32_t)(num / span);
        }
    }
    return kCurve[0].nits;
}

static int parse_suid_msg(const uint8_t *buf, uint32_t len, uint64_t *lo, uint64_t *hi) {
    uint32_t pos = 0;
    int got_lo = 0, got_hi = 0;
    while (pos < len) {
        uint64_t tag = 0;
        if (!pb_read_varint(buf, len, &pos, &tag)) return 0;
        const uint32_t fid = (uint32_t)(tag >> 3);
        const uint32_t wt = (uint32_t)(tag & 7u);
        if (fid == 1u && wt == 1u) {
            if (len - pos < 8u) return 0;
            *lo = als_le64(buf + pos);
            pos += 8u;
            got_lo = 1;
        } else if (fid == 2u && wt == 1u) {
            if (len - pos < 8u) return 0;
            *hi = als_le64(buf + pos);
            pos += 8u;
            got_hi = 1;
        } else if (!pb_skip_field(buf, len, &pos, wt)) {
            return 0;
        }
    }
    return got_lo && got_hi;
}

static int parse_suid_event(const uint8_t *buf, uint32_t len, uint64_t *out_lo, uint64_t *out_hi) {
    uint32_t pos = 0;
    while (pos < len) {
        uint64_t tag = 0;
        if (!pb_read_varint(buf, len, &pos, &tag)) return 0;
        const uint32_t fid = (uint32_t)(tag >> 3);
        const uint32_t wt = (uint32_t)(tag & 7u);
        if (fid == 2u && wt == 2u) {
            uint64_t sub_len = 0;
            if (!pb_read_varint(buf, len, &pos, &sub_len) || sub_len > (uint64_t)(len - pos)) return 0;
            uint64_t lo = 0, hi = 0;
            if (parse_suid_msg(buf + pos, (uint32_t)sub_len, &lo, &hi) && (lo | hi)) {
                *out_lo = lo;
                *out_hi = hi;
                return 1;
            }
            pos += (uint32_t)sub_len;
        } else if (!pb_skip_field(buf, len, &pos, wt)) {
            return 0;
        }
    }
    return 0;
}

static int parse_sensor_event(const uint8_t *buf, uint32_t len, uint32_t *out_raw_f32, uint32_t *out_acc) {
    uint32_t pos = 0;
    int has_lux = 0;
    uint32_t acc = 0;
    while (pos < len) {
        uint64_t tag = 0;
        if (!pb_read_varint(buf, len, &pos, &tag)) return 0;
        const uint32_t fid = (uint32_t)(tag >> 3);
        const uint32_t wt = (uint32_t)(tag & 7u);
        if (fid == 1u && wt == 5u) {
            if (len - pos < 4u) return 0;
            if (!has_lux) {
                *out_raw_f32 = als_le32(buf + pos);
                has_lux = 1;
            }
            pos += 4u;
        } else if (fid == 1u && wt == 2u) {
            uint64_t plen = 0;
            if (!pb_read_varint(buf, len, &pos, &plen) || plen > (uint64_t)(len - pos)) return 0;
            if (!has_lux && plen >= 4u) {
                *out_raw_f32 = als_le32(buf + pos);
                has_lux = 1;
            }
            pos += (uint32_t)plen;
        } else if (fid == 2u && wt == 0u) {
            uint64_t v = 0;
            if (!pb_read_varint(buf, len, &pos, &v)) return 0;
            acc = (uint32_t)v;
        } else if (!pb_skip_field(buf, len, &pos, wt)) {
            return 0;
        }
    }
    *out_acc = acc;
    return has_lux;
}

static uint32_t parse_error_event(const uint8_t *buf, uint32_t len) {
    uint32_t pos = 0;
    while (pos < len) {
        uint64_t tag = 0;
        if (!pb_read_varint(buf, len, &pos, &tag)) break;
        const uint32_t fid = (uint32_t)(tag >> 3);
        const uint32_t wt = (uint32_t)(tag & 7u);
        if (fid == 1u && wt == 0u) {
            uint64_t v = 0;
            if (pb_read_varint(buf, len, &pos, &v)) return (uint32_t)v;
            break;
        }
        if (!pb_skip_field(buf, len, &pos, wt)) break;
    }
    return 0;
}

static void handle_client_event(ShengAlsState *s, uint64_t ev_suid_lo, uint64_t ev_suid_hi,
                                const uint8_t *ev_buf, uint32_t ev_len,
                                uint8_t *reply_qmi, uint32_t reply_cap, uint32_t *reply_len, int *got_sample) {
    uint32_t pos = 0;
    uint32_t msg_id = 0;
    int has_msg_id = 0;
    const uint8_t *payload = NULL;
    uint32_t payload_len = 0;

    while (pos < ev_len) {
        uint64_t tag = 0;
        if (!pb_read_varint(ev_buf, ev_len, &pos, &tag)) return;
        const uint32_t fid = (uint32_t)(tag >> 3);
        const uint32_t wt = (uint32_t)(tag & 7u);
        if (fid == 1u && wt == 5u) {
            if (ev_len - pos < 4u) return;
            msg_id = als_le32(ev_buf + pos);
            pos += 4u;
            has_msg_id = 1;
        } else if (fid == 1u && wt == 0u) {
            uint64_t v = 0;
            if (!pb_read_varint(ev_buf, ev_len, &pos, &v)) return;
            msg_id = (uint32_t)v;
            has_msg_id = 1;
        } else if (fid == 3u && wt == 2u) {
            uint64_t plen = 0;
            if (!pb_read_varint(ev_buf, ev_len, &pos, &plen) || plen > (uint64_t)(ev_len - pos)) return;
            payload = ev_buf + pos;
            payload_len = (uint32_t)plen;
            pos += (uint32_t)plen;
        } else if (!pb_skip_field(ev_buf, ev_len, &pos, wt)) {
            return;
        }
    }
    if (!has_msg_id) return;
    __atomic_store_n(&s->last_ind_msgid, msg_id, __ATOMIC_RELAXED);

    if (ev_suid_lo == SHENG_ALS_SUID_LOOKUP && ev_suid_hi == SHENG_ALS_SUID_LOOKUP &&
        msg_id == SHENG_ALS_MSG_SUID_EVENT && payload) {
        uint64_t found_lo = 0, found_hi = 0;
        if (!s->suid_found && parse_suid_event(payload, payload_len, &found_lo, &found_hi)) {
            __atomic_store_n(&s->suid_lo, found_lo, __ATOMIC_RELAXED);
            __atomic_store_n(&s->suid_hi, found_hi, __ATOMIC_RELAXED);
            __atomic_store_n(&s->suid_found, 1u, __ATOMIC_RELEASE);
            const uint32_t n = sheng_als_build_sub_req(reply_qmi, reply_cap, ++s->txn, found_lo, found_hi, 0);
            if (n) {
                *reply_len = n;
                __atomic_store_n(&s->state, SHENG_ALS_SUB_ONCHANGE, __ATOMIC_RELEASE);
            }
        }
        return;
    }

    if (!s->suid_found || ev_suid_lo != s->suid_lo || ev_suid_hi != s->suid_hi) return;

    if (msg_id == SHENG_ALS_MSG_SENSOR_EVENT && payload) {
        uint32_t raw_f32 = 0, acc = 0, mlux = 0;
        if (parse_sensor_event(payload, payload_len, &raw_f32, &acc)) {
            __atomic_store_n(&s->last_raw_f32, raw_f32, __ATOMIC_RELAXED);
            __atomic_store_n(&s->last_acc, acc, __ATOMIC_RELAXED);
            if (sheng_als_f32_to_millilux(raw_f32, &mlux)) {
                __atomic_store_n(&s->last_millilux, mlux, __ATOMIC_RELAXED);
                __atomic_fetch_add(&s->seq, 1u, __ATOMIC_RELEASE);
                __atomic_store_n(&s->state, SHENG_ALS_STREAMING, __ATOMIC_RELEASE);
                *got_sample = 1;
            } else {
                __atomic_fetch_add(&s->err_cnt, 1u, __ATOMIC_RELAXED);
            }
        }
    } else if (msg_id == SHENG_ALS_MSG_ERROR_EVENT && payload) {
        const uint32_t snserr = parse_error_event(payload, payload_len);
        __atomic_store_n(&s->last_sns_err, snserr, __ATOMIC_RELAXED);
        __atomic_fetch_add(&s->err_cnt, 1u, __ATOMIC_RELAXED);
        if (s->state == SHENG_ALS_SUB_ONCHANGE) {
            const uint32_t n = sheng_als_build_sub_req(reply_qmi, reply_cap, ++s->txn, s->suid_lo, s->suid_hi, 1);
            if (n) {
                *reply_len = n;
                __atomic_store_n(&s->state, SHENG_ALS_SUB_STREAM, __ATOMIC_RELEASE);
            }
        }
    }
}

void sheng_als_process_qmi(ShengAlsState *s, const uint8_t *data, uint32_t len, uint8_t *reply_qmi, uint32_t reply_cap,
                           uint32_t *reply_len, int *got_sample) {
    if (reply_len) *reply_len = 0u;
    if (got_sample) *got_sample = 0;
    if (!s || !data) return;

    QcomQmiMessage m;
    if (qcom_qmi_parse(data, len, &m)) return;

    if (m.type == QCOM_QMI_RESPONSE && m.message == SHENG_ALS_QMI_REQ) {
        __atomic_fetch_add(&s->resp_cnt, 1u, __ATOMIC_RELAXED);
        uint32_t sz = 0;
        const uint8_t *tlv2 = qcom_qmi_tlv(&m, 0x02u, &sz);
        if (tlv2 && sz >= 4u) {
            const uint16_t res = als_le16(tlv2);
            const uint16_t err = als_le16(tlv2 + 2);
            if (res != 0u) {
                __atomic_store_n(&s->last_qmi_err, err ? (uint32_t)err : (uint32_t)res, __ATOMIC_RELAXED);
                __atomic_fetch_add(&s->err_cnt, 1u, __ATOMIC_RELAXED);
            }
        }
        const uint8_t *tlv10 = qcom_qmi_tlv(&m, 0x10u, &sz);
        if (tlv10 && sz >= 8u) {
            __atomic_store_n(&s->client_id, als_le64(tlv10), __ATOMIC_RELAXED);
        }
        const uint8_t *tlv11 = qcom_qmi_tlv(&m, 0x11u, &sz);
        if (tlv11 && sz >= 4u) {
            const uint32_t res11 = als_le32(tlv11);
            __atomic_store_n(&s->last_resp_res, res11, __ATOMIC_RELAXED);
            if (res11 != 0u) __atomic_fetch_add(&s->err_cnt, 1u, __ATOMIC_RELAXED);
        }
        return;
    }

    if (m.type != QCOM_QMI_INDICATION ||
        (m.message != SHENG_ALS_QMI_IND && m.message != SHENG_ALS_QMI_JUMBO_IND)) return;
    __atomic_fetch_add(&s->ind_cnt, 1u, __ATOMIC_RELAXED);

    uint32_t tlv_sz = 0;
    const uint8_t *tlv2 = qcom_qmi_tlv(&m, 0x02u, &tlv_sz);
    if (!tlv2 || tlv_sz < 2u) return;
    const uint32_t pb_len = als_le16(tlv2);
    if (2u + pb_len > tlv_sz) return;
    const uint8_t *pb = tlv2 + 2u;

    /* Pass 1: extract outer field 1 suid regardless of field ordering */
    uint64_t ev_suid_lo = 0, ev_suid_hi = 0;
    int have_suid = 0;
    uint32_t pos = 0;
    while (pos < pb_len) {
        uint64_t tag = 0;
        if (!pb_read_varint(pb, pb_len, &pos, &tag)) return;
        const uint32_t fid = (uint32_t)(tag >> 3);
        const uint32_t wt = (uint32_t)(tag & 7u);
        if (fid == 1u && wt == 2u) {
            uint64_t slen = 0;
            if (!pb_read_varint(pb, pb_len, &pos, &slen) || slen > (uint64_t)(pb_len - pos)) return;
            if (parse_suid_msg(pb + pos, (uint32_t)slen, &ev_suid_lo, &ev_suid_hi)) have_suid = 1;
            pos += (uint32_t)slen;
        } else if (!pb_skip_field(pb, pb_len, &pos, wt)) {
            return;
        }
    }
    if (!have_suid) return;

    /* Pass 2: process repeated field 2 events */
    pos = 0;
    uint32_t dummy_len = 0;
    int dummy_sample = 0;
    uint32_t *out_len = reply_len ? reply_len : &dummy_len;
    int *out_sample = got_sample ? got_sample : &dummy_sample;
    while (pos < pb_len) {
        uint64_t tag = 0;
        if (!pb_read_varint(pb, pb_len, &pos, &tag)) break;
        const uint32_t fid = (uint32_t)(tag >> 3);
        const uint32_t wt = (uint32_t)(tag & 7u);
        if (fid == 2u && wt == 2u) {
            uint64_t elen = 0;
            if (!pb_read_varint(pb, pb_len, &pos, &elen) || elen > (uint64_t)(pb_len - pos)) break;
            uint32_t next_len = 0;
            int ev_sample = 0;
            handle_client_event(s, ev_suid_lo, ev_suid_hi, pb + pos, (uint32_t)elen,
                                reply_qmi, reply_cap, &next_len, &ev_sample);
            if (next_len) *out_len = next_len;
            if (ev_sample) *out_sample = 1;
            pos += (uint32_t)elen;
        } else if (!pb_skip_field(pb, pb_len, &pos, wt)) {
            break;
        }
    }
}

void sheng_als_reset(void) {
    gAls = (ShengAlsState){0};
}

int sheng_als_is_suspended(void) {
    return __atomic_load_n(&gAlsSuspended, __ATOMIC_ACQUIRE) != 0u;
}

void sheng_als_set_suspended(int suspended) {
    const uint32_t next = suspended ? 1u : 0u;
    const uint32_t prev = __atomic_exchange_n(&gAlsSuspended, next, __ATOMIC_ACQ_REL);
    if (prev && !next && __atomic_load_n(&gAls.seq, __ATOMIC_ACQUIRE) != 0u) {
        const uint32_t mlux = __atomic_load_n(&gAls.last_millilux, __ATOMIC_RELAXED);
        if (sheng_backlight_als_sample) sheng_backlight_als_sample(mlux);
        if (sheng_als_hid_sample) sheng_als_hid_sample(mlux);
    }
}

void sheng_als_poll_service(QcomQrtr *q) {
    if (!q) return;
    const int idx = qcom_qrtr_find_remote(q, SHENG_ALS_QRTR_SERVICE);
    if (idx < 0) {
        if (gAls.state != SHENG_ALS_IDLE) sheng_als_reset();
        return;
    }
    const uint32_t node = q->remote[idx].node;
    const uint32_t port = q->remote[idx].port;
    if (gAls.state != SHENG_ALS_IDLE && gAls.remote_node == node && gAls.remote_port == port) return;

    sheng_als_reset();
    __atomic_store_n(&gAls.remote_node, node, __ATOMIC_RELAXED);
    __atomic_store_n(&gAls.remote_port, port, __ATOMIC_RELAXED);

    uint8_t qmi[128];
    const uint32_t qmi_len = sheng_als_build_suid_req(qmi, sizeof qmi, ++gAls.txn);
    if (qmi_len && !qcom_qrtr_send_data(q, SHENG_ALS_QRTR_PORT, node, port, qmi, qmi_len)) {
        __atomic_store_n(&gAls.state, SHENG_ALS_SUID_SENT, __ATOMIC_RELEASE);
    }
}

void sheng_als_on_qrtr_data(void *context, QcomQrtr *q, uint32_t port, uint32_t node, uint32_t from_port, const uint8_t *data,
                            uint32_t length) {
    (void)context;
    (void)from_port;
    if (!q || !data) return;

    uint8_t reply[128];
    uint32_t reply_len = 0;
    int got_sample = 0;
    sheng_als_process_qmi(&gAls, data, length, reply, sizeof reply, &reply_len, &got_sample);

    if (reply_len) {
        const uint32_t dst_node = gAls.remote_port ? gAls.remote_node : node;
        const uint32_t dst_port = gAls.remote_port ? gAls.remote_port : from_port;
        if (qcom_qrtr_send_data(q, port, dst_node, dst_port, reply, reply_len)) {
            __atomic_fetch_add(&gAls.err_cnt, 1u, __ATOMIC_RELAXED);
        }
    }
    if (got_sample && !sheng_als_is_suspended()) {
        const uint32_t mlux = __atomic_load_n(&gAls.last_millilux, __ATOMIC_RELAXED);
        if (sheng_backlight_als_sample) sheng_backlight_als_sample(mlux);
        if (sheng_als_hid_sample) sheng_als_hid_sample(mlux);
    }
}

static void als_put_ch(char *out, size_t *at, size_t cap, char c) {
    if (*at + 1u < cap) out[(*at)++] = c;
}
static void als_put_str(char *out, size_t *at, size_t cap, const char *s) {
    for (size_t i = 0; s[i] && *at + 1u < cap; ++i) out[(*at)++] = s[i];
}
static void als_put_u32(char *out, size_t *at, size_t cap, uint32_t v) {
    char d[10];
    unsigned n = 0;
    do { d[n++] = (char)('0' + (v % 10u)); v /= 10u; } while (v && n < 10u);
    while (n && *at + 1u < cap) out[(*at)++] = d[--n];
}
static void als_put_u32_pad3(char *out, size_t *at, size_t cap, uint32_t v) {
    als_put_ch(out, at, cap, (char)('0' + ((v / 100u) % 10u)));
    als_put_ch(out, at, cap, (char)('0' + ((v / 10u) % 10u)));
    als_put_ch(out, at, cap, (char)('0' + (v % 10u)));
}
static void als_put_hex32(char *out, size_t *at, size_t cap, uint32_t v) {
    for (int shift = 28; shift >= 0; shift -= 4) {
        als_put_ch(out, at, cap, "0123456789abcdef"[(v >> (unsigned)shift) & 15u]);
    }
}
static void als_put_hex64(char *out, size_t *at, size_t cap, uint64_t v) {
    als_put_hex32(out, at, cap, (uint32_t)(v >> 32));
    als_put_hex32(out, at, cap, (uint32_t)v);
}

size_t sheng_als_diag_text(char *out, size_t cap) {
    if (!out || !cap) return 0;
    const uint32_t st = __atomic_load_n(&gAls.state, __ATOMIC_ACQUIRE);
    const uint32_t node = __atomic_load_n(&gAls.remote_node, __ATOMIC_RELAXED);
    const uint32_t port = __atomic_load_n(&gAls.remote_port, __ATOMIC_RELAXED);
    const uint64_t slo = __atomic_load_n(&gAls.suid_lo, __ATOMIC_RELAXED);
    const uint64_t shi = __atomic_load_n(&gAls.suid_hi, __ATOMIC_RELAXED);
    const uint32_t mlux = __atomic_load_n(&gAls.last_millilux, __ATOMIC_RELAXED);
    const uint32_t raw = __atomic_load_n(&gAls.last_raw_f32, __ATOMIC_RELAXED);
    const uint32_t acc = __atomic_load_n(&gAls.last_acc, __ATOMIC_RELAXED);
    const uint32_t seq = __atomic_load_n(&gAls.seq, __ATOMIC_RELAXED);
    const uint32_t resp = __atomic_load_n(&gAls.resp_cnt, __ATOMIC_RELAXED);
    const uint32_t ind = __atomic_load_n(&gAls.ind_cnt, __ATOMIC_RELAXED);
    const uint32_t err = __atomic_load_n(&gAls.err_cnt, __ATOMIC_RELAXED);
    const uint32_t qerr = __atomic_load_n(&gAls.last_qmi_err, __ATOMIC_RELAXED);
    const uint32_t snserr = __atomic_load_n(&gAls.last_sns_err, __ATOMIC_RELAXED);
    const uint32_t rres = __atomic_load_n(&gAls.last_resp_res, __ATOMIC_RELAXED);
    const uint32_t imsg = __atomic_load_n(&gAls.last_ind_msgid, __ATOMIC_RELAXED);
    const uint64_t cid = __atomic_load_n(&gAls.client_id, __ATOMIC_RELAXED);

    size_t at = 0;
    als_put_str(out, &at, cap, "als: st="); als_put_u32(out, &at, cap, st);
    als_put_str(out, &at, cap, " node="); als_put_u32(out, &at, cap, node);
    als_put_ch(out, &at, cap, ':'); als_put_u32(out, &at, cap, port);
    als_put_str(out, &at, cap, " suid="); als_put_hex64(out, &at, cap, shi);
    als_put_ch(out, &at, cap, ':'); als_put_hex64(out, &at, cap, slo);
    als_put_str(out, &at, cap, " lux="); als_put_u32(out, &at, cap, mlux / 1000u);
    als_put_ch(out, &at, cap, '.'); als_put_u32_pad3(out, &at, cap, mlux % 1000u);
    als_put_str(out, &at, cap, " raw="); als_put_hex32(out, &at, cap, raw);
    als_put_str(out, &at, cap, " acc="); als_put_u32(out, &at, cap, acc);
    als_put_str(out, &at, cap, " seq="); als_put_u32(out, &at, cap, seq);
    als_put_str(out, &at, cap, " resp="); als_put_u32(out, &at, cap, resp);
    als_put_str(out, &at, cap, " ind="); als_put_u32(out, &at, cap, ind);
    als_put_str(out, &at, cap, " err="); als_put_u32(out, &at, cap, err);
    als_put_str(out, &at, cap, " qerr="); als_put_u32(out, &at, cap, qerr);
    als_put_str(out, &at, cap, " snserr="); als_put_u32(out, &at, cap, snserr);
    als_put_str(out, &at, cap, " rres="); als_put_u32(out, &at, cap, rres);
    als_put_str(out, &at, cap, " imsg="); als_put_u32(out, &at, cap, imsg);
    als_put_str(out, &at, cap, " cid="); als_put_hex64(out, &at, cap, cid);
    als_put_ch(out, &at, cap, '\n');
    out[at] = 0;
    return at;
}
