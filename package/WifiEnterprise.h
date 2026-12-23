// SPDX-License-Identifier: BSD-2-Clause-Patent
// Pure C/C++ IEEE 802.1X Enterprise detection, RSN/WPA1 IE AKM parsing, and
// Apple80211 kCipherKey (PMK/MSK) decoding helpers. Host-tested with ASan/UBSan.
#ifndef SHENG_WIFI_ENTERPRISE_H
#define SHENG_WIFI_ENTERPRISE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "nw_abi.h"

static inline uint16_t sheng_ent_u16_le(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t sheng_ent_u32_le(const uint8_t *p) {
  uint32_t v = 0;
  memcpy(&v, p, 4);
  return v;
}

/* Parse RSN IE (0x30) AKM list and return NW_EAP_AKM_* bits. */
static inline uint32_t sheng_wifi_parse_rsn_akms(const uint8_t *ie, size_t len) {
  if (!ie || len < 4 || ie[0] != 0x30) return 0;
  const size_t elen = ie[1];
  if (elen + 2 > len || elen < 2) return 0;
  size_t off = 4; /* id(1) + len(1) + version(2) */
  const size_t end = 2 + elen;
  if (sheng_ent_u16_le(ie + 2) != 1u) return 0;
  if (off + 4 > end) return 0;
  off += 4; /* group cipher suite */
  if (off + 2 > end) return 0;
  const uint16_t pw_count = sheng_ent_u16_le(ie + off);
  off += 2;
  if (pw_count > 16u || off + (size_t)pw_count * 4u > end) return 0;
  off += (size_t)pw_count * 4u;
  if (off + 2 > end) return 0;
  const uint16_t akm_count = sheng_ent_u16_le(ie + off);
  off += 2;
  if (akm_count > 16u || off + (size_t)akm_count * 4u > end) return 0;
  uint32_t mask = 0;
  for (uint16_t i = 0; i < akm_count; ++i, off += 4) {
    const uint8_t *s = ie + off;
    if (s[0] == 0x00 && s[1] == 0x0f && s[2] == 0xac) {
      if (s[3] == 1 || s[3] == 3) mask |= NW_EAP_AKM_RSN_8021X;
      else if (s[3] == 5 || s[3] == 9) mask |= NW_EAP_AKM_RSN_8021X_SHA256;
      else if (s[3] == 11 || s[3] == 12) mask |= NW_EAP_AKM_SUITE_B_192;
    }
  }
  return mask;
}

/* Parse Microsoft WPA1 Vendor IE (0xdd, 00:50:f2:01) AKM list and return NW_EAP_AKM_WPA_8021X if present. */
static inline uint32_t sheng_wifi_parse_wpa1_akms(const uint8_t *ie, size_t len) {
  if (!ie || len < 10 || ie[0] != 0xdd) return 0;
  const size_t elen = ie[1];
  if (elen + 2 > len || elen < 8) return 0;
  if (!(ie[2] == 0x00 && ie[3] == 0x50 && ie[4] == 0xf2 && ie[5] == 0x01)) return 0;
  if (sheng_ent_u16_le(ie + 6) != 1u) return 0;
  size_t off = 8;
  const size_t end = 2 + elen;
  if (off + 4 > end) return 0;
  off += 4; /* group cipher */
  if (off + 2 > end) return 0;
  const uint16_t pw_count = sheng_ent_u16_le(ie + off);
  off += 2;
  if (pw_count > 16u || off + (size_t)pw_count * 4u > end) return 0;
  off += (size_t)pw_count * 4u;
  if (off + 2 > end) return 0;
  const uint16_t akm_count = sheng_ent_u16_le(ie + off);
  off += 2;
  if (akm_count > 16u || off + (size_t)akm_count * 4u > end) return 0;
  for (uint16_t i = 0; i < akm_count; ++i, off += 4) {
    const uint8_t *s = ie + off;
    if (s[0] == 0x00 && s[1] == 0x50 && s[2] == 0xf2 && s[3] == 1) return NW_EAP_AKM_WPA_8021X;
  }
  return 0;
}

/* Walk an IE stream (beacon IEs or assoc_request rest[]) and return combined NW_EAP_AKM_* bits.
 * Optionally copies the first RSN IE (0x30) or WPA1 IE into out_ie (up to out_cap). */
static inline uint32_t sheng_wifi_extract_rsn_ie(const uint8_t *ies, size_t len,
                                                 uint8_t *out_ie, size_t out_cap,
                                                 size_t *out_ie_len) {
  if (out_ie_len) *out_ie_len = 0;
  if (!ies || len < 2) return 0;
  uint32_t mask = 0;
  const uint8_t *best = NULL;
  size_t best_len = 0;
  for (size_t off = 0; off + 2 <= len; ) {
    const uint8_t id = ies[off];
    const size_t elen = ies[off + 1];
    const size_t total = 2u + elen;
    if (off + total > len) break;
    if (id == 0x30) {
      const uint32_t m = sheng_wifi_parse_rsn_akms(ies + off, total);
      mask |= m;
      if (!best || (m && (!best_len || best[0] != 0x30))) {
        best = ies + off;
        best_len = total;
      }
    } else if (id == 0xdd && elen >= 8 &&
               ies[off + 2] == 0x00 && ies[off + 3] == 0x50 &&
               ies[off + 4] == 0xf2 && ies[off + 5] == 0x01) {
      const uint32_t m = sheng_wifi_parse_wpa1_akms(ies + off, total);
      mask |= m;
      if (!best) {
        best = ies + off;
        best_len = total;
      }
    }
    off += total;
  }
  if (out_ie && out_ie_len && best && best_len > 0 && best_len <= out_cap) {
    memcpy(out_ie, best, best_len);
    *out_ie_len = best_len;
  }
  return mask;
}

/* Bit-shift-proof Enterprise 802.1X classifier:
 * - Step A: key_length > 0 with cipher 6 (PSK PMK) or 10 (passphrase) -> unconditionally Personal (0).
 * - Step B: RSN/WPA1 IE from assoc_request rest[] or target BSS with 802.1X AKM -> Enterprise mask.
 * - Step C: Hidden-SSID fallback: key_length == 0 && auth_upper != 0 -> Enterprise (RSN 802.1X | SHA256). */
static inline uint32_t sheng_wifi_classify_enterprise(uint32_t key_length, uint32_t key_cipher,
                                                      uint32_t auth_upper,
                                                      const uint8_t *req_ies, size_t req_ies_len,
                                                      const uint8_t *bss_ies, size_t bss_ies_len,
                                                      uint8_t *out_ie, size_t out_cap,
                                                      size_t *out_ie_len) {
  if (out_ie_len) *out_ie_len = 0;
  if (key_length > 0 && (key_cipher == 6u || key_cipher == 10u)) return 0;
  if (key_length > 0 && key_cipher != 7u) return 0;

  uint32_t mask = 0;
  if (req_ies && req_ies_len >= 2) {
    mask = sheng_wifi_extract_rsn_ie(req_ies, req_ies_len, out_ie, out_cap, out_ie_len);
  }
  if (!mask && bss_ies && bss_ies_len >= 2) {
    mask = sheng_wifi_extract_rsn_ie(bss_ies, bss_ies_len, out_ie, out_cap, out_ie_len);
  }
  if (!mask && key_length == 0 && auth_upper != 0) {
    mask = NW_EAP_AKM_RSN_8021X | NW_EAP_AKM_RSN_8021X_SHA256;
  }
  return mask;
}

/* Parse Apple80211 apple80211_key (kCipherKey type=3 SET, 148 B on macOS 27.3) from eapolclient:
 *   0x00: uint32_t version (1)
 *   0x04: uint32_t key_len
 *   0x08: uint32_t key_cipher_type (0=NONE clear, 6=PMK 32..64B, 9=MSK 32..64B -> first 32B)
 *   0x0c: uint16_t key_flags
 *   0x0e: uint16_t key_index
 *   0x10: uint8_t  key[64] (0x10..0x4f)
 *   0x50: uint32_t key_rsc_len
 *   0x54: uint8_t  key_rsc[8]
 *   0x5c: uint8_t  key_ea[6] (authenticator BSSID; 0xa4 fallback only for legacy >=170 B callers)
 *   0x64..0x93: WoWL KCK/KEK (total 0x94 = 148 B)
 * Returns: 1 = valid 32B PMK extracted into out_pmk, 0 = CIPHER_NONE (ignore/clear), -1 = invalid. */
static inline int sheng_wifi_parse_cipher_key(const uint8_t *buf, size_t len,
                                              uint8_t out_pmk[32],
                                              uint8_t out_bssid[6],
                                              int *out_has_bssid) {
  if (out_pmk) memset(out_pmk, 0, 32);
  if (out_bssid) memset(out_bssid, 0, 6);
  if (out_has_bssid) *out_has_bssid = 0;
  if (!buf || len < 0x10u || !out_pmk) return -1;
  const uint32_t version = sheng_ent_u32_le(buf + 0x00);
  const uint32_t key_len = sheng_ent_u32_le(buf + 0x04);
  const uint32_t cipher  = sheng_ent_u32_le(buf + 0x08);
  if (version != 1u) return -1;
  if (cipher == 0u) return 0;
  if (cipher == 6u || cipher == 9u) {
    if (key_len < 32u || key_len > 64u || len < 0x10u + key_len) return -1;
  } else {
    return -1;
  }
  memcpy(out_pmk, buf + 0x10, 32);
  if (out_bssid && out_has_bssid) {
    const uint8_t *ea = NULL;
    if (len >= 0x62u) {
      const uint8_t *cand = buf + 0x5c;
      if ((cand[0] | cand[1] | cand[2] | cand[3] | cand[4] | cand[5]) != 0) ea = cand;
    }
    if (!ea && len >= 0xaau) {
      const uint8_t *cand = buf + 0xa4;
      if ((cand[0] | cand[1] | cand[2] | cand[3] | cand[4] | cand[5]) != 0) ea = cand;
    }
    if (ea) {
      memcpy(out_bssid, ea, 6);
      *out_has_bssid = 1;
    }
  }
  return 1;
}

#endif /* SHENG_WIFI_ENTERPRISE_H */
