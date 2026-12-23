#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host ASan/UBSan tests for package/WifiEnterprise.h (802.1X Enterprise detection & PMK/MSK decoding)."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]

TEST_CPP = r"""
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include "nw_abi.h"
#include "WifiEnterprise.h"

static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }

int main() {
    // RSN IEs
    const uint8_t rsn_eap[] = {
        0x30, 0x14, 1, 0,
        0x00, 0x0f, 0xac, 4,
        1, 0, 0x00, 0x0f, 0xac, 4,
        1, 0, 0x00, 0x0f, 0xac, 1,
        0, 0
    };
    const uint8_t rsn_eap_sha256[] = {
        0x30, 0x14, 1, 0,
        0x00, 0x0f, 0xac, 4,
        1, 0, 0x00, 0x0f, 0xac, 4,
        1, 0, 0x00, 0x0f, 0xac, 5,
        0xc0, 0x00
    };
    const uint8_t rsn_suite_b[] = {
        0x30, 0x14, 1, 0,
        0x00, 0x0f, 0xac, 9,
        1, 0, 0x00, 0x0f, 0xac, 9,
        1, 0, 0x00, 0x0f, 0xac, 12,
        0xc0, 0x00
    };
    const uint8_t rsn_psk[] = {
        0x30, 0x14, 1, 0,
        0x00, 0x0f, 0xac, 4,
        1, 0, 0x00, 0x0f, 0xac, 4,
        1, 0, 0x00, 0x0f, 0xac, 2,
        0, 0
    };
    const uint8_t wpa1_eap[] = {
        0xdd, 0x16, 0x00, 0x50, 0xf2, 0x01, 1, 0,
        0x00, 0x50, 0xf2, 2,
        1, 0, 0x00, 0x50, 0xf2, 2,
        1, 0, 0x00, 0x50, 0xf2, 1
    };

    uint8_t ie[258]; size_t ie_len = 0;

    // Step A: Personal key always excluded even if auth_upper != 0 or IE present.
    assert(sheng_wifi_classify_enterprise(12, 10, 0x80, rsn_eap, sizeof rsn_eap, nullptr, 0, ie, sizeof ie, &ie_len) == 0);
    assert(sheng_wifi_classify_enterprise(32, 6, 0x80, rsn_eap, sizeof rsn_eap, nullptr, 0, ie, sizeof ie, &ie_len) == 0);

    // Step B: RSN/WPA1 IE AKM ground truth (immune to auth_upper bit shift).
    uint32_t m = sheng_wifi_classify_enterprise(0, 0, 0, rsn_eap, sizeof rsn_eap, nullptr, 0, ie, sizeof ie, &ie_len);
    assert(m == NW_EAP_AKM_RSN_8021X && ie_len == sizeof rsn_eap && !memcmp(ie, rsn_eap, ie_len));

    m = sheng_wifi_classify_enterprise(0, 0, 0, nullptr, 0, rsn_eap_sha256, sizeof rsn_eap_sha256, ie, sizeof ie, &ie_len);
    assert(m == NW_EAP_AKM_RSN_8021X_SHA256 && ie_len == sizeof rsn_eap_sha256);

    m = sheng_wifi_classify_enterprise(0, 0, 0, rsn_suite_b, sizeof rsn_suite_b, nullptr, 0, ie, sizeof ie, &ie_len);
    assert(m == NW_EAP_AKM_SUITE_B_192);

    m = sheng_wifi_classify_enterprise(0, 0, 0, nullptr, 0, wpa1_eap, sizeof wpa1_eap, ie, sizeof ie, &ie_len);
    assert(m == NW_EAP_AKM_WPA_8021X && ie_len == sizeof wpa1_eap);

    // PSK IE with key_len==0 and auth_upper==0 is NOT Enterprise.
    assert(sheng_wifi_classify_enterprise(0, 0, 0, rsn_psk, sizeof rsn_psk, nullptr, 0, ie, sizeof ie, &ie_len) == 0);

    // Step C: Hidden-SSID fallback (key_len==0 && auth_upper != 0).
    m = sheng_wifi_classify_enterprise(0, 0, 0x20, nullptr, 0, nullptr, 0, ie, sizeof ie, &ie_len);
    assert(m == (NW_EAP_AKM_RSN_8021X | NW_EAP_AKM_RSN_8021X_SHA256));

    // PMKSA cipher 7 allowed with IE.
    m = sheng_wifi_classify_enterprise(16, 7, 0, rsn_eap, sizeof rsn_eap, nullptr, 0, ie, sizeof ie, &ie_len);
    assert(m == NW_EAP_AKM_RSN_8021X);

    // Truncated/malformed IEs must not crash or match.
    const uint8_t bad_rsn[] = {0x30, 0x14, 1, 0, 0x00, 0x0f};
    assert(sheng_wifi_parse_rsn_akms(bad_rsn, sizeof bad_rsn) == 0);
    assert(sheng_wifi_extract_rsn_ie(bad_rsn, sizeof bad_rsn, ie, sizeof ie, &ie_len) == 0 && ie_len == 0);

    // Live macOS 27.3 apple80211_key wire size: 148 B (0x94) with key_ea at 0x5c.
    uint8_t key148[148]; memset(key148, 0, sizeof key148);
    uint8_t pmk[32], bssid[6]; int has_bssid = 0;

    put32(key148 + 0x00, 1); put32(key148 + 0x04, 32); put32(key148 + 0x08, 6);
    for (int i = 0; i < 32; ++i) key148[0x10 + i] = uint8_t(0x10 + i);
    memcpy(key148 + 0x5c, "\x68\x28\xcf\x24\x93\x10", 6);
    assert(sheng_wifi_parse_cipher_key(key148, sizeof key148, pmk, bssid, &has_bssid) == 1);
    assert(has_bssid == 1 && !memcmp(bssid, "\x68\x28\xcf\x24\x93\x10", 6));
    assert(!memcmp(pmk, key148 + 0x10, 32));

    memset(key148, 0, sizeof key148);
    put32(key148 + 0x00, 1); put32(key148 + 0x04, 64); put32(key148 + 0x08, 9);
    for (int i = 0; i < 64; ++i) key148[0x10 + i] = uint8_t(0x80 + i);
    memcpy(key148 + 0x5c, "\x02\x11\x22\x33\x44\x55", 6);
    assert(sheng_wifi_parse_cipher_key(key148, sizeof key148, pmk, bssid, &has_bssid) == 1);
    assert(has_bssid == 1 && !memcmp(bssid, "\x02\x11\x22\x33\x44\x55", 6));
    assert(!memcmp(pmk, key148 + 0x10, 32));

    // Legacy 180 B buffer with key_ea at 0xa4 fallback still works.
    uint8_t keybuf[180]; memset(keybuf, 0, sizeof keybuf);
    put32(keybuf + 0x00, 1); put32(keybuf + 0x04, 32); put32(keybuf + 0x08, 6);
    for (int i = 0; i < 32; ++i) keybuf[0x10 + i] = uint8_t(0x10 + i);
    memcpy(keybuf + 0xa4, "\x02\xaa\xbb\xcc\xdd\xee", 6);
    assert(sheng_wifi_parse_cipher_key(keybuf, sizeof keybuf, pmk, bssid, &has_bssid) == 1);
    assert(has_bssid == 1 && !memcmp(bssid, "\x02\xaa\xbb\xcc\xdd\xee", 6));
    assert(!memcmp(pmk, keybuf + 0x10, 32));

    memset(keybuf, 0, sizeof keybuf);
    put32(keybuf + 0x00, 1); put32(keybuf + 0x04, 64); put32(keybuf + 0x08, 6);
    for (int i = 0; i < 64; ++i) keybuf[0x10 + i] = uint8_t(0x40 + i);
    assert(sheng_wifi_parse_cipher_key(keybuf, sizeof keybuf, pmk, bssid, &has_bssid) == 1);
    assert(has_bssid == 0 && !memcmp(pmk, keybuf + 0x10, 32));

    memset(keybuf, 0, sizeof keybuf);
    put32(keybuf + 0x00, 1); put32(keybuf + 0x04, 64); put32(keybuf + 0x08, 9);
    for (int i = 0; i < 64; ++i) keybuf[0x10 + i] = uint8_t(0x80 + i);
    assert(sheng_wifi_parse_cipher_key(keybuf, sizeof keybuf, pmk, bssid, &has_bssid) == 1);
    assert(has_bssid == 0 && !memcmp(pmk, keybuf + 0x10, 32));

    put32(keybuf + 0x08, 0);
    assert(sheng_wifi_parse_cipher_key(keybuf, sizeof keybuf, pmk, bssid, &has_bssid) == 0);

    // Malformed lengths/versions rejected.
    put32(keybuf + 0x08, 6); put32(keybuf + 0x04, 31);
    assert(sheng_wifi_parse_cipher_key(keybuf, sizeof keybuf, pmk, bssid, &has_bssid) == -1);
    put32(keybuf + 0x00, 2); put32(keybuf + 0x04, 32);
    assert(sheng_wifi_parse_cipher_key(keybuf, sizeof keybuf, pmk, bssid, &has_bssid) == -1);
    put32(keybuf + 0x00, 1); put32(keybuf + 0x08, 9); put32(keybuf + 0x04, 65);
    assert(sheng_wifi_parse_cipher_key(keybuf, sizeof keybuf, pmk, bssid, &has_bssid) == -1);

    puts("PASS: WifiEnterprise.h RSN/WPA1 AKM parsing, Personal exclusion, hidden-SSID fallback, PMK/MSK decoding");
    return 0;
}
"""

with tempfile.TemporaryDirectory() as tmp:
    src = Path(tmp) / 'test.cpp'
    exe = Path(tmp) / 'test'
    src.write_text(TEST_CPP, encoding='utf-8')
    subprocess.run([
        'clang++', '-std=c++17', '-Wall', '-Wextra', '-Werror', '-O1', '-g',
        '-fsanitize=address,undefined',
        '-I', str(root / 'drivers/Ath12kWifi/include'),
        '-I', str(root / 'package'),
        str(src), '-o', str(exe),
    ], check=True)
    subprocess.run([str(exe)], check=True)
