/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* The IPC router link to the audio DSP (GLINK channel "IPCRTR", which the DSP opens) and the service locator on it. The DSP's protection
 * domains (audio, charger, sensors) ask the application processor's locator which domains provide a service before they start; the
 * battery manager runs in the charger domain. Started with adsp=2. Everything runs in the DSP thread's callbacks: each packet is
 * handled at once and any answer is queued with sheng_adsp_send, so nothing here waits. */
#include <stddef.h>
#include <stdint.h>
#include "QcomQrtr.h"
#include "ShengAdsp.h"
#include "ShengAls.h"

/* [0] stage (1 channel registered, 2 link up, 3 the DSP's hello, negative: registration failed), [1] packets in, [2] data packets in,
 * [3] bad packets, [4] packets out, [5] sends refused, [6] locator requests, [7] locator answers, [8] the DSP's node, [9] services the
 * DSP announced, [10] link ups, [11] link downs, [12] data for ports we do not have, [13] the last locator request's service name
 * length | its first byte << 8 */
volatile int32_t native_qrtr_stats[16];
/* the services the DSP announced, as service:instance in hex */
char native_qrtr_text[96];

enum {kLocalNode = 1, kLocatorPort = 1};

static const char *const kAudio[] = {"avs/audio", NULL};
static const char *const kGps[] = {"gps/gps_service", NULL};
static const QcomPdDomain kDomains[] = {
    {"msm/adsp/audio_pd", 74, kAudio},   {"msm/adsp/root_pd", 74, NULL}, {"msm/adsp/charger_pd", 74, NULL},
    {"msm/adsp/sensor_pd", 74, NULL},    {"msm/cdsp/root_pd", 76, NULL}, {"msm/modem/root_pd", 180, kGps},
};

static QcomQrtr gQrtr;
static ShengAdspChannel *gChannel;
enum {kLocNamesCap = 384};
static char gLocNames[kLocNamesCap];
static volatile uint32_t gLocNamesLen, gLocLastMsg, gLocOtherMsg;

static void recordLocName(const uint8_t *name, uint32_t size)
{
    while (size && !name[size - 1]) --size;
    if (!size) return;
    const uint32_t used = gLocNamesLen;
    for (uint32_t at = 0; at < used;) {
        uint32_t end = at;
        while (end < used && gLocNames[end] != ' ') ++end;
        if (end - at == size) {
            uint32_t i = 0;
            while (i < size) {
                const char ch = (name[i] >= 32 && name[i] < 127) ? (char)name[i] : '?';
                if (gLocNames[at + i] != ch) break;
                ++i;
            }
            if (i == size) return;
        }
        at = end + (end < used && gLocNames[end] == ' ');
    }
    uint32_t next = used;
    if (size >= kLocNamesCap || (next ? 1u : 0u) + size > kLocNamesCap - 1u - next) return;
    if (next) gLocNames[next++] = ' ';
    for (uint32_t i = 0; i < size; ++i)
        gLocNames[next++] = (name[i] >= 32 && name[i] < 127) ? (char)name[i] : '?';
    gLocNames[next] = 0;
    __atomic_store_n(&gLocNamesLen, next, __ATOMIC_RELEASE);
}

static int send(void *context, const uint8_t *packet, uint32_t length)
{
    (void)context;
    return sheng_adsp_send(gChannel, packet, length) ? -1 : 0;
}

static void hex(char *out, unsigned *at, unsigned cap, uint32_t value)
{
    char digits[8];
    unsigned n = 0;
    do {digits[n++] = "0123456789abcdef"[value & 15]; value >>= 4;} while (value && n < 8);
    while (n && *at + 1 < cap) out[(*at)++] = digits[--n];
}

static void counters(void)
{
    native_qrtr_stats[1] = (int32_t)gQrtr.rx_packets;
    native_qrtr_stats[2] = (int32_t)gQrtr.rx_data;
    native_qrtr_stats[3] = (int32_t)gQrtr.rx_bad;
    native_qrtr_stats[4] = (int32_t)gQrtr.tx_packets;
    native_qrtr_stats[5] = (int32_t)gQrtr.tx_refused;
    native_qrtr_stats[8] = gQrtr.hello_received ? (int32_t)gQrtr.remote_node : -1;
    native_qrtr_stats[9] = (int32_t)gQrtr.remote_count;
    native_qrtr_stats[12] = (int32_t)gQrtr.rx_unrouted;
    if (gQrtr.hello_received && native_qrtr_stats[0] == 2) native_qrtr_stats[0] = 3;
    unsigned at = 0;
    const unsigned cap = sizeof native_qrtr_text;
    for (uint32_t i = 0; i < gQrtr.remote_count && at + 4 < cap; ++i) {
        if (at) native_qrtr_text[at++] = ' ';
        hex(native_qrtr_text, &at, cap, gQrtr.remote[i].service);
        if (at + 1 < cap) native_qrtr_text[at++] = ':';
        hex(native_qrtr_text, &at, cap, gQrtr.remote[i].instance);
    }
    native_qrtr_text[at] = 0;
}

static void locator(void *context, QcomQrtr *q, uint32_t port, uint32_t node, uint32_t from, const uint8_t *data, uint32_t length)
{
    (void)context;
    uint8_t answer[480];
    QcomQmiMessage m;
    uint32_t size = 0;
    native_qrtr_stats[6]++;
    if (!qcom_qmi_parse(data, length, &m)) {
        __atomic_store_n(&gLocLastMsg, m.message, __ATOMIC_RELAXED);
        if (m.message != QCOM_SERVLOC_GET_DOMAIN_LIST) __atomic_fetch_add(&gLocOtherMsg, 1, __ATOMIC_RELAXED);
        const uint8_t *name = qcom_qmi_tlv(&m, 0x01, &size);
        if (name) {
            native_qrtr_stats[13] = (int32_t)(size | (size ? (uint32_t)name[0] << 8 : 0));
            recordLocName(name, size);
        }
    }
    const uint32_t n = qcom_servloc_answer(kDomains, sizeof kDomains / sizeof kDomains[0], data, length, answer, sizeof answer);
    if (n && !qcom_qrtr_send_data(q, port, node, from, answer, n)) native_qrtr_stats[7]++;
}

static void linkState(void *context, int up)
{
    (void)context;
    if (up) {
        native_qrtr_stats[10]++;
        /* a fresh link: forget the old one's hello and services, keep ours */
        gQrtr.hello_sent = gQrtr.hello_received = 0;
        __atomic_store_n(&gQrtr.remote_count, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&gQrtr.lookup_count, 0, __ATOMIC_RELEASE);
        gQrtr.lookup_total = 0;
        gQrtr.del_lookups = 0;
        gQrtr.remote_overflow = 0;
        gQrtr.remote_node = QCOM_QRTR_NODE_BROADCAST;
        native_qrtr_stats[0] = 2;
        sheng_als_reset();
        qcom_qrtr_start(&gQrtr);
    } else {
        native_qrtr_stats[11]++;
        native_qrtr_stats[0] = 1;
        sheng_als_reset();
    }
    counters();
}

static void linkReceive(void *context, const uint8_t *data, uint32_t length)
{
    (void)context;
    qcom_qrtr_receive(&gQrtr, data, length);
    sheng_als_poll_service(&gQrtr);
    counters();
}

void sheng_qrtr_start(void)
{
    static const ShengAdspClient client = {linkState, linkReceive};
    qcom_qrtr_init(&gQrtr, kLocalNode, send, NULL);
    qcom_qrtr_add_service(&gQrtr, QCOM_SERVLOC_SERVICE, QCOM_SERVLOC_INSTANCE, kLocatorPort, locator, NULL);
    qcom_qrtr_add_service(&gQrtr, 0, 0, SHENG_ALS_QRTR_PORT, sheng_als_on_qrtr_data, NULL);
    gChannel = sheng_adsp_channel("IPCRTR", 1024, 8, 0, &client, NULL);
    native_qrtr_stats[0] = gChannel ? 1 : -1;
}

static void put_ch(char *out, size_t *at, size_t cap, char c)
{
    if (*at + 1 < cap) out[(*at)++] = c;
}

static void put_str(char *out, size_t *at, size_t cap, const char *s)
{
    for (size_t i = 0; s[i] && *at + 1 < cap; ++i) out[(*at)++] = s[i];
}

static void put_n(char *out, size_t *at, size_t cap, const char *s, size_t n)
{
    for (size_t i = 0; i < n && *at + 1 < cap; ++i) out[(*at)++] = s[i];
}

static void put_hex(char *out, size_t *at, size_t cap, uint32_t value)
{
    char digits[8];
    unsigned n = 0;
    do {digits[n++] = "0123456789abcdef"[value & 15]; value >>= 4;} while (value && n < 8);
    while (n && *at + 1 < cap) out[(*at)++] = digits[--n];
}

static void put_u32(char *out, size_t *at, size_t cap, uint32_t value)
{
    char digits[10];
    unsigned n = 0;
    do {digits[n++] = (char)('0' + (value % 10u)); value /= 10u;} while (value && n < 10);
    while (n && *at + 1 < cap) out[(*at)++] = digits[--n];
}

static int is_tftp_service(uint32_t service)
{
    return service == 0x1000u || service == 0x1001u || service == 0x1002u;
}

size_t sheng_qrtr_diag_text(char *out, size_t cap)
{
    if (!out || !cap) return 0;
    uint32_t rcount = __atomic_load_n(&gQrtr.remote_count, __ATOMIC_ACQUIRE);
    if (rcount > QCOM_QRTR_MAX_REMOTE) rcount = QCOM_QRTR_MAX_REMOTE;
    uint32_t lcount = __atomic_load_n(&gQrtr.lookup_count, __ATOMIC_ACQUIRE);
    if (lcount > QCOM_QRTR_MAX_LOOKUPS) lcount = QCOM_QRTR_MAX_LOOKUPS;
    uint32_t loclen = __atomic_load_n(&gLocNamesLen, __ATOMIC_ACQUIRE);
    if (loclen > kLocNamesCap - 1u) loclen = kLocNamesCap - 1u;

    unsigned has_190 = 0, has_tftp = 0;
    for (uint32_t i = 0; i < rcount; ++i) {
        if (gQrtr.remote[i].service == 0x190u) has_190 = 1;
        if (is_tftp_service(gQrtr.remote[i].service)) has_tftp = 1;
    }
    for (uint32_t i = 0; i < lcount; ++i) {
        if (is_tftp_service(gQrtr.lookups[i].service)) has_tftp = 1;
    }

    size_t at = 0;
    put_str(out, &at, cap, "qrtr-svcs (");
    put_u32(out, &at, cap, rcount);
    put_str(out, &at, cap, ", ovf=");
    put_u32(out, &at, cap, gQrtr.remote_overflow);
    put_str(out, &at, cap, ", has_0x190=");
    put_ch(out, &at, cap, has_190 ? '1' : '0');
    put_str(out, &at, cap, ", has_tftp=");
    put_ch(out, &at, cap, has_tftp ? '1' : '0');
    put_str(out, &at, cap, "):");
    for (uint32_t i = 0; i < rcount; ++i) {
        put_ch(out, &at, cap, ' ');
        put_hex(out, &at, cap, gQrtr.remote[i].service);
        put_ch(out, &at, cap, ':');
        put_hex(out, &at, cap, gQrtr.remote[i].instance);
        put_ch(out, &at, cap, '@');
        put_hex(out, &at, cap, gQrtr.remote[i].node);
        put_ch(out, &at, cap, ':');
        put_hex(out, &at, cap, gQrtr.remote[i].port);
    }
    put_ch(out, &at, cap, '\n');

    put_str(out, &at, cap, "qrtr-lookups (");
    put_u32(out, &at, cap, lcount);
    put_ch(out, &at, cap, '/');
    put_u32(out, &at, cap, gQrtr.lookup_total);
    put_str(out, &at, cap, ", del=");
    put_u32(out, &at, cap, gQrtr.del_lookups);
    put_str(out, &at, cap, "):");
    for (uint32_t i = 0; i < lcount; ++i) {
        put_ch(out, &at, cap, ' ');
        put_hex(out, &at, cap, gQrtr.lookups[i].service);
        put_ch(out, &at, cap, ':');
        put_hex(out, &at, cap, gQrtr.lookups[i].instance);
        put_ch(out, &at, cap, '@');
        put_hex(out, &at, cap, gQrtr.lookups[i].node);
        put_ch(out, &at, cap, ':');
        put_hex(out, &at, cap, gQrtr.lookups[i].port);
    }
    put_ch(out, &at, cap, '\n');

    put_str(out, &at, cap, "qrtr-servloc (req=");
    put_u32(out, &at, cap, (uint32_t)native_qrtr_stats[6]);
    put_str(out, &at, cap, ", ans=");
    put_u32(out, &at, cap, (uint32_t)native_qrtr_stats[7]);
    put_str(out, &at, cap, ", last_msg=0x");
    put_hex(out, &at, cap, __atomic_load_n(&gLocLastMsg, __ATOMIC_RELAXED));
    put_str(out, &at, cap, ", other=");
    put_u32(out, &at, cap, __atomic_load_n(&gLocOtherMsg, __ATOMIC_RELAXED));
    put_str(out, &at, cap, "):");
    if (loclen) {
        put_ch(out, &at, cap, ' ');
        put_n(out, &at, cap, gLocNames, loclen);
    }
    put_ch(out, &at, cap, '\n');

    out[at] = 0;
    return at;
}
