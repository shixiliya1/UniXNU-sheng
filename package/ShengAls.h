/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#ifndef SHENG_ALS_H
#define SHENG_ALS_H

#include <stddef.h>
#include <stdint.h>
#include "QcomQrtr.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SHENG_ALS_QRTR_SERVICE     0x190u
#define SHENG_ALS_QRTR_PORT        2u
#define SHENG_ALS_QMI_REQ          0x0020u
#define SHENG_ALS_QMI_IND          0x0021u
#define SHENG_ALS_QMI_JUMBO_IND    0x0022u
#define SHENG_ALS_SUID_LOOKUP      0xababababababababULL
#define SHENG_ALS_MSG_SUID_REQ     512u
#define SHENG_ALS_MSG_SUID_EVENT   768u
#define SHENG_ALS_MSG_ERROR_EVENT  130u
#define SHENG_ALS_MSG_SENSOR_CFG   513u
#define SHENG_ALS_MSG_ON_CHANGE    514u
#define SHENG_ALS_MSG_SENSOR_EVENT 1025u
#define SHENG_ALS_MAX_MILLILUX     200000000u
#define SHENG_ALS_DELIVERY_NO_WAKEUP 1u

enum {
    SHENG_ALS_IDLE = 0,
    SHENG_ALS_SUID_SENT = 1,
    SHENG_ALS_SUB_ONCHANGE = 2,
    SHENG_ALS_SUB_STREAM = 3,
    SHENG_ALS_STREAMING = 4,
};

typedef struct {
    uint32_t state;
    uint32_t remote_node;
    uint32_t remote_port;
    uint16_t txn;
    uint8_t suid_found;
    uint8_t reserved;
    uint64_t suid_lo;
    uint64_t suid_hi;
    uint32_t last_millilux;
    uint32_t last_raw_f32;
    uint32_t last_acc;
    uint32_t seq;
    uint32_t resp_cnt;
    uint32_t ind_cnt;
    uint32_t err_cnt;
    uint32_t last_qmi_err;
    uint32_t last_sns_err;
    uint32_t last_resp_res;
    uint32_t last_ind_msgid;
    uint64_t client_id;
} ShengAlsState;

uint32_t sheng_als_build_suid_req(uint8_t *out, uint32_t cap, uint16_t txn);
uint32_t sheng_als_build_sub_req(uint8_t *out, uint32_t cap, uint16_t txn, uint64_t suid_lo, uint64_t suid_hi, int streaming_1hz);
int sheng_als_f32_to_millilux(uint32_t bits, uint32_t *out_millilux);
uint32_t sheng_als_nits_for_millilux(uint32_t milli_lux);

void sheng_als_process_qmi(ShengAlsState *s, const uint8_t *data, uint32_t len, uint8_t *reply_qmi, uint32_t reply_cap,
                           uint32_t *reply_len, int *got_sample);

void sheng_als_reset(void);
void sheng_als_set_suspended(int suspended);
int sheng_als_is_suspended(void);
void sheng_als_poll_service(QcomQrtr *q);
void sheng_als_on_qrtr_data(void *context, QcomQrtr *q, uint32_t port, uint32_t node, uint32_t from_port, const uint8_t *data,
                            uint32_t length);
size_t sheng_als_diag_text(char *out, size_t cap);

#ifdef __cplusplus
}
#endif
#endif
