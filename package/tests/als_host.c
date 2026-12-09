/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../ShengAls.h"
#include "../ShengAlsHidPolicy.h"

static unsigned checks;
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: FAIL %s\n", __FILE__, __LINE__, #x); exit(1); } ++checks; } while (0)

static uint32_t bl_hits;
static uint32_t bl_last_mlux;
void sheng_backlight_als_sample(uint32_t milli_lux) {
    ++bl_hits;
    bl_last_mlux = milli_lux;
}

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | ((uint16_t)p[1] << 8)); }
static int has_subbytes(const uint8_t *hay, uint32_t hlen, const char *needle, uint32_t nlen) {
    if (!hay || !needle || nlen == 0u || hlen < nlen) return 0;
    for (uint32_t i = 0; i <= hlen - nlen; ++i) {
        if (memcmp(hay + i, needle, nlen) == 0) return 1;
    }
    return 0;
}
static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr32(uint8_t *p, uint32_t v) { wr16(p, (uint16_t)v); wr16(p + 2, (uint16_t)(v >> 16)); }
static void wr64(uint8_t *p, uint64_t v) { wr32(p, (uint32_t)v); wr32(p + 4, (uint32_t)(v >> 32)); }

static uint32_t make_qmi_ind(uint8_t *out, uint16_t txn, const uint8_t *pb, uint32_t pb_len) {
    const uint32_t tlv_len = 2u + pb_len;
    const uint32_t msg_len = 3u + tlv_len;
    out[0] = QCOM_QMI_INDICATION;
    wr16(out + 1, txn);
    wr16(out + 3, SHENG_ALS_QMI_IND);
    wr16(out + 5, (uint16_t)msg_len);
    out[7] = 0x02u;
    wr16(out + 8, (uint16_t)tlv_len);
    wr16(out + 10, (uint16_t)pb_len);
    memcpy(out + 12, pb, pb_len);
    return 12u + pb_len;
}

static uint32_t make_qmi_resp(uint8_t *out, uint16_t txn, uint16_t res, uint16_t err, uint64_t client_id, int has_res11, uint32_t res11) {
    uint32_t at = 7u;
    out[0] = QCOM_QMI_RESPONSE;
    wr16(out + 1, txn);
    wr16(out + 3, SHENG_ALS_QMI_REQ);
    out[at++] = 0x02u; wr16(out + at, 4u); at += 2u; wr16(out + at, res); wr16(out + at + 2u, err); at += 4u;
    out[at++] = 0x10u; wr16(out + at, 8u); at += 2u; wr64(out + at, client_id); at += 8u;
    if (has_res11) {
        out[at++] = 0x11u; wr16(out + at, 4u); at += 2u; wr32(out + at, res11); at += 4u;
    }
    wr16(out + 5, (uint16_t)(at - 7u));
    return at;
}

static uint32_t make_event_msg(uint8_t *pb, uint64_t suid_lo, uint64_t suid_hi, uint32_t msg_id,
                               const uint8_t *payload, uint32_t plen, int suid_last) {
    uint8_t ev[128];
    uint32_t ep = 0;
    ev[ep++] = 0x0du; /* fixed32 msg_id = 1 */
    wr32(ev + ep, msg_id);
    ep += 4u;
    if (payload && plen) {
        ev[ep++] = 0x1au;
        ev[ep++] = (uint8_t)plen;
        memcpy(ev + ep, payload, plen);
        ep += plen;
    }

    uint32_t p = 0;
    if (!suid_last) {
        pb[p++] = 0x0au; pb[p++] = 18u;
        pb[p++] = 0x09u; wr64(pb + p, suid_lo); p += 8;
        pb[p++] = 0x11u; wr64(pb + p, suid_hi); p += 8;
    }
    pb[p++] = 0x12u; pb[p++] = (uint8_t)ep;
    memcpy(pb + p, ev, ep);
    p += ep;
    if (suid_last) {
        pb[p++] = 0x0au; pb[p++] = 18u;
        pb[p++] = 0x09u; wr64(pb + p, suid_lo); p += 8;
        pb[p++] = 0x11u; wr64(pb + p, suid_hi); p += 8;
    }
    return p;
}

static void test_f32_and_curve(void) {
    uint32_t mlux = 999;
    CHECK(sheng_als_f32_to_millilux(0x00000000u, &mlux) && mlux == 0u);     /* +0.0 */
    CHECK(sheng_als_f32_to_millilux(0x80000000u, &mlux) && mlux == 0u);     /* -0.0 */
    CHECK(sheng_als_f32_to_millilux(0x3f000000u, &mlux) && mlux == 500u);   /* 0.5 */
    CHECK(sheng_als_f32_to_millilux(0x3f800000u, &mlux) && mlux == 1000u);  /* 1.0 */
    CHECK(sheng_als_f32_to_millilux(0x437a8000u, &mlux) && mlux == 250500u);/* 250.5 */
    CHECK(sheng_als_f32_to_millilux(0x41440000u, &mlux) && mlux == 12250u); /* 12.25 */
    CHECK(sheng_als_f32_to_millilux(0x3a83126fu, &mlux) && mlux == 1u);     /* ~0.001 */
    CHECK(sheng_als_f32_to_millilux(0x4e6e6b28u, &mlux) && mlux == SHENG_ALS_MAX_MILLILUX); /* 1e9 -> clamp */
    CHECK(!sheng_als_f32_to_millilux(0xbf800000u, &mlux));                  /* -1.0 rejected */
    CHECK(!sheng_als_f32_to_millilux(0x7fc00000u, &mlux));                  /* NaN rejected */
    CHECK(!sheng_als_f32_to_millilux(0x7f800000u, &mlux));                  /* +Inf rejected */

    CHECK(sheng_als_nits_for_millilux(0u) == 18u);
    CHECK(sheng_als_nits_for_millilux(5000u) == 45u);
    CHECK(sheng_als_nits_for_millilux(100000u) == 155u);
    CHECK(sheng_als_nits_for_millilux(8000000u) == 500u);
    CHECK(sheng_als_nits_for_millilux(50000000u) == 500u);

    uint32_t prev = 0;
    for (uint32_t x = 0; x <= 10000000u; x += 2500u) {
        const uint32_t n = sheng_als_nits_for_millilux(x);
        CHECK(n >= 18u && n <= 500u && n >= prev);
        prev = n;
    }
}

static void test_protocol_flow(void) {
    uint8_t req[128];
    const uint32_t rlen = sheng_als_build_suid_req(req, sizeof req, 0x0001u);
    CHECK(rlen > 12u && req[0] == QCOM_QMI_REQUEST && rd16(req + 3) == SHENG_ALS_QMI_REQ);
    CHECK(req[7] == 0x01u && rd16(req + 8) == (uint16_t)(rlen - 10u) && rd16(req + 10) == (uint16_t)(rlen - 12u));
    /* pb[20] = 0x15 (fixed32 msg_id=512), pb[25..30] = 0x1a 04 08 01 10 01 (APSS=1, NO_WAKEUP=1) */
    CHECK(req[12 + 20] == 0x15u && req[12 + 21] == 0x00u && req[12 + 22] == 0x02u && req[12 + 23] == 0u && req[12 + 24] == 0u);
    CHECK(req[12 + 25] == 0x1au && req[12 + 26] == 4u && req[12 + 27] == 0x08u && req[12 + 28] == 1u && req[12 + 29] == 0x10u && req[12 + 30] == SHENG_ALS_DELIVERY_NO_WAKEUP);
    CHECK(has_subbytes(req + 12, rlen - 12u, "ambient_light", 13u));

    ShengAlsState st = {0};
    st.state = SHENG_ALS_SUID_SENT;
    uint8_t ind[256], pb[256], reply[128];
    uint32_t reply_len = 0;
    int got_sample = 0;

    /* 1. QMI response OK + client_id + TLV 0x11 result=0, and non-zero TLV 0x11 check */
    const uint32_t resp_len = make_qmi_resp(ind, 1u, 0u, 0u, 0x123456789abcdef0ULL, 1, 0u);
    sheng_als_process_qmi(&st, ind, resp_len, reply, sizeof reply, &reply_len, &got_sample);
    CHECK(st.resp_cnt == 1u && st.err_cnt == 0u && st.client_id == 0x123456789abcdef0ULL && st.last_resp_res == 0u && reply_len == 0u && !got_sample);
    const uint32_t bad_resp_len = make_qmi_resp(ind, 2u, 0u, 0u, 0x123456789abcdef0ULL, 1, 4u);
    sheng_als_process_qmi(&st, ind, bad_resp_len, reply, sizeof reply, &reply_len, &got_sample);
    CHECK(st.resp_cnt == 2u && st.err_cnt == 1u && st.last_resp_res == 4u);
    st.err_cnt = 0u; st.last_resp_res = 0u;

    /* 2. Empty sns_suid_event -> no subscribe */
    uint32_t pb_len = make_event_msg(pb, SHENG_ALS_SUID_LOOKUP, SHENG_ALS_SUID_LOOKUP, SHENG_ALS_MSG_SUID_EVENT, NULL, 0u, 0);
    sheng_als_process_qmi(&st, ind, make_qmi_ind(ind, 1u, pb, pb_len), reply, sizeof reply, &reply_len, &got_sample);
    CHECK(!st.suid_found && reply_len == 0u);

    /* 3. SUID discovered -> emits ON_CHANGE_CONFIG (514) */
    const uint64_t slo = 0x1122334455667788ULL, shi = 0x99aabbccddeeff00ULL;
    uint8_t suid_ev[32];
    suid_ev[0] = 0x12u; suid_ev[1] = 18u;
    suid_ev[2] = 0x09u; wr64(suid_ev + 3, slo);
    suid_ev[11] = 0x11u; wr64(suid_ev + 12, shi);
    pb_len = make_event_msg(pb, SHENG_ALS_SUID_LOOKUP, SHENG_ALS_SUID_LOOKUP, SHENG_ALS_MSG_SUID_EVENT, suid_ev, 20u, 0);
    sheng_als_process_qmi(&st, ind, make_qmi_ind(ind, 2u, pb, pb_len), reply, sizeof reply, &reply_len, &got_sample);
    CHECK(st.suid_found && st.suid_lo == slo && st.suid_hi == shi && st.state == SHENG_ALS_SUB_ONCHANGE);
    CHECK(reply_len > 12u && rd16(reply + 3) == SHENG_ALS_QMI_REQ);

    /* 4. SNS_STD_ERROR_EVENT (130) -> falls back to SENSOR_CONFIG (513) @ 1.0Hz */
    const uint8_t err_ev[] = {0x08u, 0x05u};
    pb_len = make_event_msg(pb, slo, shi, SHENG_ALS_MSG_ERROR_EVENT, err_ev, sizeof err_ev, 0);
    sheng_als_process_qmi(&st, ind, make_qmi_ind(ind, 3u, pb, pb_len), reply, sizeof reply, &reply_len, &got_sample);
    CHECK(st.err_cnt == 1u && st.last_sns_err == 5u && st.state == SHENG_ALS_SUB_STREAM);
    CHECK(reply_len > 12u && rd16(reply + 3) == SHENG_ALS_QMI_REQ);

    /* 5. Unpacked float32 sensor event (250.5 lux, acc=3) */
    uint8_t sens_ev[16] = {0x0du};
    wr32(sens_ev + 1, 0x437a8000u);
    sens_ev[5] = 0x10u; sens_ev[6] = 3u;
    pb_len = make_event_msg(pb, slo, shi, SHENG_ALS_MSG_SENSOR_EVENT, sens_ev, 7u, 0);
    sheng_als_process_qmi(&st, ind, make_qmi_ind(ind, 4u, pb, pb_len), reply, sizeof reply, &reply_len, &got_sample);
    CHECK(got_sample == 1 && st.state == SHENG_ALS_STREAMING && st.last_millilux == 250500u && st.last_acc == 3u && st.seq == 1u);

    /* 6. Packed repeated float32 sensor event (12.25 lux) with suid appearing AFTER events */
    uint8_t packed_ev[16] = {0x0au, 0x08u};
    wr32(packed_ev + 2, 0x41440000u);
    wr32(packed_ev + 6, 0x4479c000u);
    packed_ev[10] = 0x10u; packed_ev[11] = 2u;
    pb_len = make_event_msg(pb, slo, shi, SHENG_ALS_MSG_SENSOR_EVENT, packed_ev, 12u, 1);
    sheng_als_process_qmi(&st, ind, make_qmi_ind(ind, 5u, pb, pb_len), reply, sizeof reply, &reply_len, &got_sample);
    CHECK(got_sample == 1 && st.last_millilux == 12250u && st.last_acc == 2u && st.seq == 2u);

    /* 7. Truncated packet -> no crash, no sample */
    sheng_als_process_qmi(&st, ind, 15u, reply, sizeof reply, &reply_len, &got_sample);
    CHECK(!got_sample && reply_len == 0u && st.seq == 2u);
}

static struct {
    uint8_t pkts[8][512];
    uint32_t lens[8];
    unsigned count;
} qrtr_tx;

static int qrtr_capture(void *ctx, const uint8_t *pkt, uint32_t len) {
    (void)ctx;
    if (qrtr_tx.count >= 8u || len > 512u) return -1;
    memcpy(qrtr_tx.pkts[qrtr_tx.count], pkt, len);
    qrtr_tx.lens[qrtr_tx.count++] = len;
    return 0;
}

static void test_qrtr_integration(void) {
    /* Verify QcomQrtr -> sheng_als_poll_service -> sheng_als_on_qrtr_data -> sheng_backlight_als_sample hook */
    bl_hits = 0;
    bl_last_mlux = 0;
    qrtr_tx.count = 0;
    sheng_als_reset();

    QcomQrtr q;
    qcom_qrtr_init(&q, 1u, qrtr_capture, NULL);
    CHECK(qcom_qrtr_add_service(&q, 0u, 0u, SHENG_ALS_QRTR_PORT, sheng_als_on_qrtr_data, NULL) == 0);

    /* Simulate NEW_SERVER for 0x190@5:13 */
    uint8_t ctrl[52];
    memset(ctrl, 0, sizeof ctrl);
    wr32(ctrl, 1u);
    wr32(ctrl + 4, QCOM_QRTR_NEW_SERVER);
    wr32(ctrl + 8, 5u);
    wr32(ctrl + 12, QCOM_QRTR_PORT_CTRL);
    wr32(ctrl + 20, 20u);
    wr32(ctrl + 24, 1u);
    wr32(ctrl + 28, QCOM_QRTR_PORT_CTRL);
    wr32(ctrl + 32, QCOM_QRTR_NEW_SERVER);
    wr32(ctrl + 36, SHENG_ALS_QRTR_SERVICE);
    wr32(ctrl + 40, 1u);
    wr32(ctrl + 44, 5u);
    wr32(ctrl + 48, 0x13u);
    CHECK(qcom_qrtr_receive(&q, ctrl, sizeof ctrl) == 0);
    sheng_als_poll_service(&q);
    CHECK(qrtr_tx.count == 1u); /* SUID request sent */

    /* Feed SUID discovery indication via QRTR DATA to port SHENG_ALS_QRTR_PORT */
    uint8_t pb[256], ind[256], pkt[512];
    const uint64_t slo = 0x1122334455667788ULL, shi = 0x99aabbccddeeff00ULL;
    uint8_t suid_ev[32];
    suid_ev[0] = 0x12u; suid_ev[1] = 18u;
    suid_ev[2] = 0x09u; wr64(suid_ev + 3, slo);
    suid_ev[11] = 0x11u; wr64(suid_ev + 12, shi);
    uint32_t pb_len = make_event_msg(pb, SHENG_ALS_SUID_LOOKUP, SHENG_ALS_SUID_LOOKUP, SHENG_ALS_MSG_SUID_EVENT, suid_ev, 20u, 0);
    uint32_t qmi_len = make_qmi_ind(ind, 1u, pb, pb_len);

    memset(pkt, 0, sizeof pkt);
    wr32(pkt, 1u); wr32(pkt + 4, QCOM_QRTR_DATA); wr32(pkt + 8, 5u); wr32(pkt + 12, 0x13u);
    wr32(pkt + 20, qmi_len); wr32(pkt + 24, 1u); wr32(pkt + 28, SHENG_ALS_QRTR_PORT);
    memcpy(pkt + 32, ind, qmi_len);
    CHECK(qcom_qrtr_receive(&q, pkt, 32u + ((qmi_len + 3u) & ~3u)) == 0);
    CHECK(qrtr_tx.count == 2u); /* ON_CHANGE subscribe sent */

    /* Feed ALS sensor event via QRTR DATA -> invokes sheng_backlight_als_sample */
    uint8_t sens_ev[16] = {0x0du};
    wr32(sens_ev + 1, 0x437a8000u); /* 250.5 lux */
    sens_ev[5] = 0x10u; sens_ev[6] = 3u;
    pb_len = make_event_msg(pb, slo, shi, SHENG_ALS_MSG_SENSOR_EVENT, sens_ev, 7u, 0);
    qmi_len = make_qmi_ind(ind, 2u, pb, pb_len);
    memset(pkt, 0, sizeof pkt);
    wr32(pkt, 1u); wr32(pkt + 4, QCOM_QRTR_DATA); wr32(pkt + 8, 5u); wr32(pkt + 12, 0x13u);
    wr32(pkt + 20, qmi_len); wr32(pkt + 24, 1u); wr32(pkt + 28, SHENG_ALS_QRTR_PORT);
    memcpy(pkt + 32, ind, qmi_len);
    CHECK(qcom_qrtr_receive(&q, pkt, 32u + ((qmi_len + 3u) & ~3u)) == 0);
    CHECK(bl_hits == 1u && bl_last_mlux == 250500u);
    char diag[256];
    CHECK(sheng_als_diag_text(diag, sizeof diag) > 0 && strstr(diag, "lux=250.500") != NULL);

    /* Suspend suppresses callback delivery while still tracking latest sample; resume replays it. */
    sheng_als_set_suspended(1);
    CHECK(sheng_als_is_suspended() == 1);
    wr32(sens_ev + 1, 0x41440000u); /* 12.25 lux */
    pb_len = make_event_msg(pb, slo, shi, SHENG_ALS_MSG_SENSOR_EVENT, sens_ev, 7u, 0);
    qmi_len = make_qmi_ind(ind, 3u, pb, pb_len);
    memset(pkt, 0, sizeof pkt);
    wr32(pkt, 1u); wr32(pkt + 4, QCOM_QRTR_DATA); wr32(pkt + 8, 5u); wr32(pkt + 12, 0x13u);
    wr32(pkt + 20, qmi_len); wr32(pkt + 24, 1u); wr32(pkt + 28, SHENG_ALS_QRTR_PORT);
    memcpy(pkt + 32, ind, qmi_len);
    CHECK(qcom_qrtr_receive(&q, pkt, 32u + ((qmi_len + 3u) & ~3u)) == 0);
    CHECK(bl_hits == 1u && bl_last_mlux == 250500u);
    sheng_als_set_suspended(0);
    CHECK(sheng_als_is_suspended() == 0);
    CHECK(bl_hits == 2u && bl_last_mlux == 12250u);
}

static void test_hid_policy(void) {
    ShengAlsHidPolicy pol;
    sheng_als_hid_policy_reset(&pol);
    const uint64_t MS = 1000000ULL;

    /* 1. Inactive client or 0 ReportInterval -> no dispatch, no timer. */
    ShengAlsHidDecision d = sheng_als_hid_policy_eval(&pol, 100000u, 100ULL * MS, 250000u, false, false);
    CHECK(!d.should_dispatch && d.next_timeout_ms == 0u && !pol.has_sent);
    d = sheng_als_hid_policy_eval(&pol, 100000u, 100ULL * MS, 0u, true, false);
    CHECK(!d.should_dispatch && d.next_timeout_ms == 0u && !pol.has_sent);

    /* 2. Initial active sample dispatches immediately with zero periodic timer arming. */
    d = sheng_als_hid_policy_eval(&pol, 100000u, 1000ULL * MS, 250000u, true, false);
    CHECK(d.should_dispatch && d.dispatch_lux == 100u && d.next_timeout_ms == 0u && pol.has_sent);

    /* 3. Steady light & +/-12% jitter even 10+ seconds later -> zero events and zero timer wakeups. */
    d = sheng_als_hid_policy_eval(&pol, 111000u, 3000ULL * MS, 250000u, true, false);
    CHECK(!d.should_dispatch && d.next_timeout_ms == 0u);
    d = sheng_als_hid_policy_eval(&pol, 89000u, 12000ULL * MS, 250000u, true, false);
    CHECK(!d.should_dispatch && d.next_timeout_ms == 0u);

    /* 4. Brightening 100 -> 150 lux requires 1200 ms sustained debounce; reverting within deadband cancels. */
    d = sheng_als_hid_policy_eval(&pol, 150000u, 13000ULL * MS, 250000u, true, false);
    CHECK(!d.should_dispatch && d.next_timeout_ms == 1200u);
    d = sheng_als_hid_policy_eval(&pol, 105000u, 13600ULL * MS, 250000u, true, false);
    CHECK(!d.should_dispatch && d.next_timeout_ms == 0u && pol.pending_dir == 0);
    d = sheng_als_hid_policy_eval(&pol, 150000u, 14000ULL * MS, 250000u, true, false);
    CHECK(!d.should_dispatch && d.next_timeout_ms == 1200u);
    d = sheng_als_hid_policy_eval(&pol, 150000u, 15199ULL * MS, 250000u, true, false);
    CHECK(!d.should_dispatch && d.next_timeout_ms == 1u);
    d = sheng_als_hid_policy_eval(&pol, 150000u, 15200ULL * MS, 250000u, true, false);
    CHECK(d.should_dispatch && d.dispatch_lux == 150u && d.next_timeout_ms == 0u);

    /* 5. Darkening 150 -> 50 lux waits 2500 ms; direction reversal resets timer cleanly. */
    d = sheng_als_hid_policy_eval(&pol, 50000u, 16000ULL * MS, 50000u, true, false);
    CHECK(!d.should_dispatch && d.next_timeout_ms == 2500u);
    d = sheng_als_hid_policy_eval(&pol, 200000u, 17000ULL * MS, 50000u, true, false);
    CHECK(!d.should_dispatch && d.next_timeout_ms == 1200u && pol.pending_dir == 1);
    d = sheng_als_hid_policy_eval(&pol, 50000u, 17500ULL * MS, 50000u, true, false);
    CHECK(!d.should_dispatch && d.next_timeout_ms == 2500u && pol.pending_dir == -1);
    d = sheng_als_hid_policy_eval(&pol, 50000u, 20000ULL * MS, 50000u, true, false);
    CHECK(d.should_dispatch && d.dispatch_lux == 50u && d.next_timeout_ms == 0u);

    /* 6. Pitch-dark rule: 3500 mlux -> 0 mlux triggers darkening despite < 5000 mlux delta. */
    pol.last_sent_mlux = 3500u;
    pol.last_sent_lux = 4u;
    pol.last_dispatch_ns = 21000ULL * MS;
    d = sheng_als_hid_policy_eval(&pol, 0u, 22000ULL * MS, 50000u, true, false);
    CHECK(!d.should_dispatch && d.next_timeout_ms == 2500u && pol.pending_dir == -1);
    d = sheng_als_hid_policy_eval(&pol, 0u, 24500ULL * MS, 50000u, true, false);
    CHECK(d.should_dispatch && d.dispatch_lux == 0u && d.next_timeout_ms == 0u);

    /* 7. Forced client re-open sync dispatches immediately regardless of deadband/debounce. */
    d = sheng_als_hid_policy_eval(&pol, 0u, 24550ULL * MS, 50000u, true, true);
    CHECK(d.should_dispatch && d.dispatch_lux == 0u && d.next_timeout_ms == 0u);

    /* 8. Minimum 500 ms async push gap enforced even with 50 ms ReportInterval. */
    sheng_als_hid_policy_reset(&pol);
    pol.has_sent = true;
    pol.last_sent_mlux = 100000u;
    pol.last_sent_lux = 100u;
    pol.last_dispatch_ns = 30000ULL * MS;
    pol.pending_dir = 1;
    pol.pending_since_ns = 28000ULL * MS; /* debounce already satisfied at 29200 ms */
    d = sheng_als_hid_policy_eval(&pol, 150000u, 30200ULL * MS, 50000u, true, false);
    CHECK(!d.should_dispatch && d.next_timeout_ms == 300u);
    d = sheng_als_hid_policy_eval(&pol, 150000u, 30500ULL * MS, 50000u, true, false);
    CHECK(d.should_dispatch && d.dispatch_lux == 150u && d.next_timeout_ms == 0u);
}

int main(void) {
    test_f32_and_curve();
    test_protocol_flow();
    test_qrtr_integration();
    test_hid_policy();
    printf("PASS als host: %u checks\n", checks);
    return 0;
}
