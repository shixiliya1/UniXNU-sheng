/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Switch Qualcomm A/B GPT partitions and UFS bBootLunEn on Xiaomi Pad 6S Pro (sheng). */
#define _GNU_SOURCE
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bsg.h>
#include <linux/fs.h>
#include <scsi/sg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#if defined(__has_include) && __has_include(<scsi/scsi_bsg_ufs.h>)
#include <scsi/scsi_bsg_ufs.h>
#elif defined(__has_include) && __has_include(<uapi/scsi/scsi_bsg_ufs.h>)
#include <uapi/scsi/scsi_bsg_ufs.h>
#else
struct utp_upiu_header {
  uint32_t dword_0;
  uint32_t dword_1;
  uint32_t dword_2;
};

struct utp_upiu_query {
  uint8_t opcode;
  uint8_t idn;
  uint8_t index;
  uint8_t selector;
  uint16_t reserved_osf;
  uint16_t length;
  uint32_t value;
  uint32_t reserved[2];
};

struct utp_upiu_cmd {
  uint32_t exp_data_transfer_len;
  uint8_t cdb[16];
};

struct utp_upiu_req {
  struct utp_upiu_header header;
  union {
    struct utp_upiu_cmd sc;
    struct utp_upiu_query qr;
    struct utp_upiu_query uc;
  };
};

struct ufs_bsg_request {
  uint32_t msgcode;
  struct utp_upiu_req upiu_req;
};

struct ufs_bsg_reply {
  int32_t result;
  uint32_t reply_payload_rcv_len;
  struct utp_upiu_req upiu_rsp;
};

#define UPIU_TRANSACTION_QUERY_REQ   0x16U
#define UPIU_TRANSACTION_QUERY_RSP   0x36U
#define UPIU_QUERY_OPCODE_READ_ATTR  0x03U
#define UPIU_QUERY_OPCODE_WRITE_ATTR 0x04U
#endif

#ifndef UPIU_TRANSACTION_QUERY_REQ
#define UPIU_TRANSACTION_QUERY_REQ   0x16U
#endif
#ifndef UPIU_TRANSACTION_QUERY_RSP
#define UPIU_TRANSACTION_QUERY_RSP   0x36U
#endif
#ifndef UPIU_QUERY_OPCODE_READ_ATTR
#define UPIU_QUERY_OPCODE_READ_ATTR  0x03U
#endif
#ifndef UPIU_QUERY_OPCODE_WRITE_ATTR
#define UPIU_QUERY_OPCODE_WRITE_ATTR 0x04U
#endif

_Static_assert(sizeof(struct ufs_bsg_request) == 36, "ufs_bsg_request size mismatch");
_Static_assert(sizeof(struct ufs_bsg_reply) == 40, "ufs_bsg_reply size mismatch");

#define GPT_SECTOR_SIZE     4096U
#define GPT_ENTRY_SIZE      128U
#define GPT_HEADER_SIZE     92U
#define GPT_MAX_ENTRIES     128U
#define GPT_SIGNATURE       0x5452415020494645ULL
#define GPT_ATTR_ACTIVE_BIT (1ULL << 50)
#define UFS_ATTR_BOOT_LU_EN 0x00U
#define QUERY_FUNC_READ     0x01U
#define QUERY_FUNC_WRITE    0x81U

static uint16_t read_le16(const uint8_t *p) {
  return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t read_le32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t read_le64(const uint8_t *p) {
  return (uint64_t)read_le32(p) | ((uint64_t)read_le32(p + 4) << 32);
}

static void write_le32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xFFU);
  p[1] = (uint8_t)((v >> 8) & 0xFFU);
  p[2] = (uint8_t)((v >> 16) & 0xFFU);
  p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void write_le64(uint8_t *p, uint64_t v) {
  write_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
  write_le32(p + 4, (uint32_t)(v >> 32));
}

static uint32_t gpt_crc32(const uint8_t *data, uint32_t len) {
  uint32_t crc = 0xFFFFFFFFU;
  for (uint32_t i = 0; i < len; i++) {
    crc ^= data[i];
    for (uint32_t b = 0; b < 8; b++) {
      crc = (crc & 1U) ? ((crc >> 1) ^ 0xEDB88320U) : (crc >> 1);
    }
  }
  return crc ^ 0xFFFFFFFFU;
}

static uint32_t gpt_name_len(const uint8_t *entry) {
  uint32_t len = 0;
  while (len < 36U && read_le16(entry + 56U + len * 2U) != 0U) {
    len++;
  }
  return len;
}

static int gpt_name_is(const uint8_t *entry, const char *ascii) {
  uint32_t len = gpt_name_len(entry);
  uint32_t i = 0;
  for (; ascii[i] != '\0'; i++) {
    if (i >= len || read_le16(entry + 56U + i * 2U) != (uint16_t)(uint8_t)ascii[i]) {
      return 0;
    }
  }
  return i == len;
}

static int gpt_name_ends(const uint8_t *entry, char tag) {
  uint32_t len = gpt_name_len(entry);
  return len >= 2U &&
         read_le16(entry + 56U + (len - 2U) * 2U) == (uint16_t)'_' &&
         read_le16(entry + 56U + (len - 1U) * 2U) == (uint16_t)(uint8_t)tag;
}

static int gpt_same_base_pair(const uint8_t *ea, const uint8_t *eb, char ta, char tb) {
  uint32_t la = gpt_name_len(ea);
  uint32_t lb = gpt_name_len(eb);
  if (la < 3U || la != lb) {
    return 0;
  }
  if (!gpt_name_ends(ea, ta) || !gpt_name_ends(eb, tb)) {
    return 0;
  }
  for (uint32_t i = 0; i < la - 2U; i++) {
    if (read_le16(ea + 56U + i * 2U) != read_le16(eb + 56U + i * 2U)) {
      return 0;
    }
  }
  return 1;
}

static int gpt_validate_header(
    const uint8_t *hdr,
    uint64_t expected_lba,
    uint64_t *alt_lba,
    uint64_t *part_lba,
    uint32_t *num_entries,
    uint32_t *entries_crc) {
  if (read_le64(hdr) != GPT_SIGNATURE) {
    return 0;
  }
  if (read_le32(hdr + 12U) != GPT_HEADER_SIZE) {
    return 0;
  }
  if (read_le64(hdr + 24U) != expected_lba) {
    return 0;
  }
  uint32_t nent = read_le32(hdr + 80U);
  uint32_t esz = read_le32(hdr + 84U);
  if (esz != GPT_ENTRY_SIZE || nent == 0U || nent > GPT_MAX_ENTRIES) {
    return 0;
  }
  uint8_t copy[GPT_HEADER_SIZE];
  memcpy(copy, hdr, GPT_HEADER_SIZE);
  write_le32(copy + 16U, 0U);
  if (gpt_crc32(copy, GPT_HEADER_SIZE) != read_le32(hdr + 16U)) {
    return 0;
  }
  if (alt_lba) *alt_lba = read_le64(hdr + 32U);
  if (part_lba) *part_lba = read_le64(hdr + 72U);
  if (num_entries) *num_entries = nent;
  if (entries_crc) *entries_crc = read_le32(hdr + 88U);
  return 1;
}

static void gpt_update_crcs(uint8_t *hdr, const uint8_t *entries, uint32_t nent) {
  uint32_t ecrc = gpt_crc32(entries, nent * GPT_ENTRY_SIZE);
  write_le32(hdr + 88U, ecrc);
  write_le32(hdr + 16U, 0U);
  uint32_t hcrc = gpt_crc32(hdr, GPT_HEADER_SIZE);
  write_le32(hdr + 16U, hcrc);
}

static int gpt_switch_entries_to_slot(uint8_t *entries, uint32_t nent, char target) {
  char other = (target == 'a') ? 'b' : 'a';
  const char *boot_t = (target == 'a') ? "boot_a" : "boot_b";
  const char *boot_o = (target == 'a') ? "boot_b" : "boot_a";
  int changed = 0;

  /* Pass 1: On LUNs holding paired slots, swap PartitionTypeGUIDs if other is active and target is inactive. */
  for (uint32_t i = 0; i < nent; i++) {
    uint8_t *et = entries + i * GPT_ENTRY_SIZE;
    if (!gpt_name_ends(et, target)) continue;
    if ((read_le64(et + 48U) & GPT_ATTR_ACTIVE_BIT) != 0ULL) continue;
    for (uint32_t j = 0; j < nent; j++) {
      uint8_t *eo = entries + j * GPT_ENTRY_SIZE;
      if (!gpt_same_base_pair(et, eo, target, other)) continue;
      if ((read_le64(eo + 48U) & GPT_ATTR_ACTIVE_BIT) == 0ULL) break;
      for (uint32_t k = 0; k < 16U; k++) {
        if (et[k] != eo[k]) {
          uint8_t tmp = et[k];
          et[k] = eo[k];
          eo[k] = tmp;
          changed = 1;
        }
      }
      break;
    }
  }

  /* Pass 2: Set priority=3, active=1, tries=7, successful=1 (0x7F) on boot_<target>;
   * priority=2, active=0 (preserving tries/successful) on boot_<other>;
   * and bit 50 on all other *_<target> / *_<other> partitions.
   */
  for (uint32_t i = 0; i < nent; i++) {
    uint8_t *e = entries + i * GPT_ENTRY_SIZE;
    uint64_t old_attr = read_le64(e + 48U);
    uint64_t new_attr = old_attr;

    if (gpt_name_is(e, boot_t)) {
      new_attr = (old_attr & ~(0x7FULL << 48)) | (0x7FULL << 48);
    } else if (gpt_name_is(e, boot_o)) {
      new_attr = (old_attr & ~(0x07ULL << 48)) | (0x02ULL << 48);
    } else if (gpt_name_ends(e, target)) {
      new_attr = old_attr | GPT_ATTR_ACTIVE_BIT;
    } else if (gpt_name_ends(e, other)) {
      new_attr = old_attr & ~GPT_ATTR_ACTIVE_BIT;
    }

    if (new_attr != old_attr) {
      write_le64(e + 48U, new_attr);
      changed = 1;
    }
  }
  return changed;
}

static int pread_full(int fd, void *buf, size_t len, uint64_t lba) {
  off_t off = (off_t)(lba * GPT_SECTOR_SIZE);
  uint8_t *p = (uint8_t *)buf;
  size_t done = 0;
  while (done < len) {
    ssize_t n = pread(fd, p + done, len - done, off + (off_t)done);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    if (n == 0) return -EIO;
    done += (size_t)n;
  }
  return 0;
}

static int pwrite_full(int fd, const void *buf, size_t len, uint64_t lba) {
  off_t off = (off_t)(lba * GPT_SECTOR_SIZE);
  const uint8_t *p = (const uint8_t *)buf;
  size_t done = 0;
  while (done < len) {
    ssize_t n = pwrite(fd, p + done, len - done, off + (off_t)done);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -errno;
    }
    if (n == 0) return -EIO;
    done += (size_t)n;
  }
  return 0;
}

static int has_marker(const uint8_t *entries, uint32_t nent, const char *marker) {
  for (uint32_t i = 0; i < nent; i++) {
    if (gpt_name_is(entries + i * GPT_ENTRY_SIZE, marker)) return 1;
  }
  return 0;
}

static int process_lun(const char *dev, const char *marker, char target, int dry_run) {
  int flags = dry_run ? O_RDONLY : (O_RDWR | O_SYNC);
  int fd = open(dev, flags);
  if (fd < 0) {
    fprintf(stderr, "open %s failed: %s\n", dev, strerror(errno));
    return -1;
  }

  uint8_t pri_hdr[GPT_SECTOR_SIZE];
  uint8_t bak_hdr[GPT_SECTOR_SIZE];
  uint8_t entries[4U * GPT_SECTOR_SIZE];
  uint8_t bak_entries[4U * GPT_SECTOR_SIZE];
  uint8_t verify[4U * GPT_SECTOR_SIZE];

  if (pread_full(fd, pri_hdr, GPT_SECTOR_SIZE, 1ULL) != 0) {
    fprintf(stderr, "%s: read primary header failed\n", dev);
    close(fd);
    return -1;
  }

  uint64_t alt_lba = 0, part_lba = 0;
  uint32_t nent = 0, pri_ecrc = 0;
  if (!gpt_validate_header(pri_hdr, 1ULL, &alt_lba, &part_lba, &nent, &pri_ecrc)) {
    fprintf(stderr, "%s: invalid primary GPT header\n", dev);
    close(fd);
    return -1;
  }
  uint32_t ent_blocks = (nent * GPT_ENTRY_SIZE + GPT_SECTOR_SIZE - 1U) / GPT_SECTOR_SIZE;
  if (ent_blocks == 0U || ent_blocks > 4U || alt_lba < part_lba + ent_blocks) {
    fprintf(stderr, "%s: unsupported GPT layout (nent=%u)\n", dev, nent);
    close(fd);
    return -1;
  }

  if (pread_full(fd, entries, ent_blocks * GPT_SECTOR_SIZE, part_lba) != 0) {
    fprintf(stderr, "%s: read primary entries failed\n", dev);
    close(fd);
    return -1;
  }
  if (gpt_crc32(entries, nent * GPT_ENTRY_SIZE) != pri_ecrc) {
    fprintf(stderr, "%s: primary entries CRC mismatch\n", dev);
    close(fd);
    return -1;
  }
  if (!has_marker(entries, nent, marker)) {
    fprintf(stderr, "%s: expected partition '%s' missing\n", dev, marker);
    close(fd);
    return -1;
  }

  if (dry_run) {
    uint64_t active_attr = 0;
    for (uint32_t i = 0; i < nent; i++) {
      const uint8_t *e = entries + i * GPT_ENTRY_SIZE;
      if (gpt_name_is(e, "boot_a") || gpt_name_is(e, "boot_b") || gpt_name_is(e, marker)) {
        active_attr = read_le64(e + 48U);
        char nm[40] = {0};
        uint32_t nl = gpt_name_len(e);
        for (uint32_t k = 0; k < nl && k < 39U; k++) {
          nm[k] = (char)read_le16(e + 56U + k * 2U);
        }
        printf("  %s: %-16s attr=0x%016llx (active=%u)\n",
               dev, nm, (unsigned long long)active_attr,
               (unsigned)((active_attr & GPT_ATTR_ACTIVE_BIT) != 0ULL));
      }
    }
    close(fd);
    return 0;
  }

  if (pread_full(fd, bak_hdr, GPT_SECTOR_SIZE, alt_lba) != 0) {
    fprintf(stderr, "%s: read backup header failed\n", dev);
    close(fd);
    return -1;
  }
  uint64_t bak_alt = 0, bak_plba = 0;
  uint32_t bak_nent = 0, bak_ecrc = 0;
  int need_resync = 0;
  int bak_hdr_ok = gpt_validate_header(bak_hdr, alt_lba, &bak_alt, &bak_plba, &bak_nent, &bak_ecrc);
  if (bak_hdr_ok && bak_alt == 1ULL && bak_nent == nent &&
      bak_plba >= part_lba + ent_blocks && bak_plba + ent_blocks <= alt_lba) {
    if (bak_ecrc != pri_ecrc) {
      printf("%s: note: backup ecrc 0x%08x != primary 0x%08x (resyncing)\n",
             dev, bak_ecrc, pri_ecrc);
      need_resync = 1;
    } else if (pread_full(fd, bak_entries, ent_blocks * GPT_SECTOR_SIZE, bak_plba) != 0 ||
               gpt_crc32(bak_entries, nent * GPT_ENTRY_SIZE) != bak_ecrc) {
      printf("%s: note: backup entries crc mismatch (resyncing)\n", dev);
      need_resync = 1;
    }
  } else {
    printf("%s: note: rebuilding backup GPT (sig=0x%016llx my=%llu alt=%llu plba=%llu nent=%u ecrc=0x%08x)\n",
           dev,
           (unsigned long long)read_le64(bak_hdr),
           (unsigned long long)read_le64(bak_hdr + 24U),
           (unsigned long long)read_le64(bak_hdr + 32U),
           (unsigned long long)read_le64(bak_hdr + 72U),
           read_le32(bak_hdr + 80U),
           read_le32(bak_hdr + 88U));
    memcpy(bak_hdr, pri_hdr, GPT_SECTOR_SIZE);
    write_le64(bak_hdr + 24U, alt_lba);
    write_le64(bak_hdr + 32U, 1ULL);
    bak_plba = alt_lba - ((nent == 96U) ? 6ULL : 4ULL);
    if (bak_plba < part_lba + ent_blocks || bak_plba + ent_blocks > alt_lba) {
      bak_plba = alt_lba - ent_blocks;
    }
    write_le64(bak_hdr + 72U, bak_plba);
    need_resync = 1;
  }

  int changed = gpt_switch_entries_to_slot(entries, nent, target);
  if (!changed && !need_resync) {
    printf("%s: already slot %c\n", dev, target);
    close(fd);
    return 0;
  }

  gpt_update_crcs(pri_hdr, entries, nent);
  gpt_update_crcs(bak_hdr, entries, nent);

  if (pwrite_full(fd, entries, ent_blocks * GPT_SECTOR_SIZE, bak_plba) != 0 ||
      pwrite_full(fd, bak_hdr, GPT_SECTOR_SIZE, alt_lba) != 0 ||
      pwrite_full(fd, entries, ent_blocks * GPT_SECTOR_SIZE, part_lba) != 0 ||
      pwrite_full(fd, pri_hdr, GPT_SECTOR_SIZE, 1ULL) != 0) {
    fprintf(stderr, "%s: GPT write failed: %s\n", dev, strerror(errno));
    close(fd);
    return -1;
  }

  fsync(fd);
  (void)ioctl(fd, BLKFLSBUF, 0);

  if (pread_full(fd, verify, GPT_SECTOR_SIZE, 1ULL) != 0 ||
      memcmp(verify, pri_hdr, GPT_SECTOR_SIZE) != 0) {
    fprintf(stderr, "%s: primary header readback mismatch!\n", dev);
    close(fd);
    return -1;
  }
  if (pread_full(fd, verify, ent_blocks * GPT_SECTOR_SIZE, part_lba) != 0 ||
      memcmp(verify, entries, ent_blocks * GPT_SECTOR_SIZE) != 0) {
    fprintf(stderr, "%s: primary entries readback mismatch!\n", dev);
    close(fd);
    return -1;
  }
  if (pread_full(fd, verify, GPT_SECTOR_SIZE, alt_lba) != 0 ||
      memcmp(verify, bak_hdr, GPT_SECTOR_SIZE) != 0) {
    fprintf(stderr, "%s: backup header readback mismatch!\n", dev);
    close(fd);
    return -1;
  }

  printf("%s: %s slot %c (verified)\n",
         dev, changed ? "switched to" : "resynced backup for", target);
  close(fd);
  return 0;
}

static int open_ufs_bsg(void) {
  static const char *const paths[] = {"/dev/ufs-bsg0", "/dev/bsg/ufs-bsg0", "/dev/ufs-bsg", "/dev/bsg/ufs-bsg"};
  for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
    int fd = open(paths[i], O_RDWR);
    if (fd >= 0) return fd;
  }
  return -1;
}

static int ufs_query_attr(int fd, uint8_t opcode, uint8_t func, uint8_t idn, uint32_t in_val, uint32_t *out_val) {
  struct sg_io_v4 io;
  struct ufs_bsg_request req;
  struct ufs_bsg_reply rep;

  memset(&io, 0, sizeof(io));
  memset(&req, 0, sizeof(req));
  memset(&rep, 0, sizeof(rep));

  req.msgcode = UPIU_TRANSACTION_QUERY_REQ;
  req.upiu_req.header.dword_0 = htobe32((uint32_t)UPIU_TRANSACTION_QUERY_REQ << 24);
  req.upiu_req.header.dword_1 = htobe32((uint32_t)func << 16);
  req.upiu_req.qr.opcode = opcode;
  req.upiu_req.qr.idn = idn;
  req.upiu_req.qr.value = htobe32(in_val);

  io.guard = 'Q';
  io.protocol = BSG_PROTOCOL_SCSI;
  io.subprotocol = BSG_SUB_PROTOCOL_SCSI_TRANSPORT;
  io.request_len = sizeof(req);
  io.request = (uint64_t)(uintptr_t)&req;
  io.max_response_len = sizeof(rep);
  io.response = (uint64_t)(uintptr_t)&rep;

  if (ioctl(fd, SG_IO, &io) < 0) {
    fprintf(stderr, "SG_IO failed: %s\n", strerror(errno));
    return -1;
  }
  if (rep.result != 0) {
    fprintf(stderr, "bsg reply result=%d\n", rep.result);
    return -1;
  }
  uint32_t d0 = be32toh(rep.upiu_rsp.header.dword_0);
  uint32_t d1 = be32toh(rep.upiu_rsp.header.dword_1);
  uint8_t tx_code = (uint8_t)((d0 >> 24) & 0x3FU);
  uint8_t rsp_code = (uint8_t)((d1 >> 8) & 0xFFU);
  if (tx_code != UPIU_TRANSACTION_QUERY_RSP || rsp_code != 0U) {
    fprintf(stderr, "query rsp error tx=0x%02x rsp=0x%02x\n", tx_code, rsp_code);
    return -1;
  }
  if (out_val) {
    *out_val = be32toh(rep.upiu_rsp.qr.value);
  }
  return 0;
}

static void print_sysfs_boot_lun(void) {
  FILE *f = fopen("/sys/devices/platform/soc/1d84000.ufshc/attributes/boot_lun_enabled", "r");
  if (!f) return;
  char buf[64] = {0};
  if (fgets(buf, sizeof(buf), f)) {
    buf[strcspn(buf, "\r\n")] = '\0';
    printf("sysfs boot_lun_enabled: %s\n", buf);
  }
  fclose(f);
}

static int run_selftest(void) {
  uint8_t buf[GPT_HEADER_SIZE] = {0};
  if (gpt_crc32((const uint8_t *)"123456789", 9) != 0xCBF43926U) {
    fprintf(stderr, "CRC32 self-test failed\n");
    return 1;
  }

  /* Minimal 2-entry GPT table: boot_a and boot_b with swapped GUIDs/flags */
  uint8_t entries[4 * GPT_ENTRY_SIZE] = {0};
  static const char a_name[] = "boot_a";
  static const char b_name[] = "boot_b";
  static const char s_name[] = "vendor_boot_a";
  static const char t_name[] = "vendor_boot_b";
  for (size_t i = 0; a_name[i]; i++) entries[56 + i * 2] = (uint8_t)a_name[i];
  for (size_t i = 0; b_name[i]; i++) entries[1 * 128 + 56 + i * 2] = (uint8_t)b_name[i];
  for (size_t i = 0; s_name[i]; i++) entries[2 * 128 + 56 + i * 2] = (uint8_t)s_name[i];
  for (size_t i = 0; t_name[i]; i++) entries[3 * 128 + 56 + i * 2] = (uint8_t)t_name[i];
  for (size_t k = 0; k < 16; k++) {
    entries[k] = (uint8_t)(0xA0 + k);
    entries[128 + k] = (uint8_t)(0xB0 + k);
    entries[2 * 128 + k] = (uint8_t)(0xC0 + k);
    entries[3 * 128 + k] = (uint8_t)(0xD0 + k);
  }
  write_le64(entries + 48, 0x7FULL << 48);
  write_le64(entries + 128 + 48, 0x42ULL << 48);
  write_le64(entries + 2 * 128 + 48, GPT_ATTR_ACTIVE_BIT);

  if (!gpt_switch_entries_to_slot(entries, 4, 'b')) {
    fprintf(stderr, "selftest: expected change to b\n");
    return 1;
  }
  if (entries[0] != 0xB0 || entries[128] != 0xA0 || entries[2 * 128] != 0xD0) {
    fprintf(stderr, "selftest: GUID swap failed\n");
    return 1;
  }
  if (((read_le64(entries + 48) >> 48) & 0x7FU) != 0x7AU ||
      ((read_le64(entries + 128 + 48) >> 48) & 0x7FU) != 0x7FU) {
    fprintf(stderr, "selftest: boot attributes wrong\n");
    return 1;
  }

  write_le64(buf, GPT_SIGNATURE);
  write_le32(buf + 12, GPT_HEADER_SIZE);
  write_le64(buf + 24, 1);
  write_le64(buf + 32, 99);
  write_le64(buf + 72, 2);
  write_le32(buf + 80, 4);
  write_le32(buf + 84, GPT_ENTRY_SIZE);
  gpt_update_crcs(buf, entries, 4);
  if (!gpt_validate_header(buf, 1, NULL, NULL, NULL, NULL)) {
    fprintf(stderr, "selftest: header validation failed\n");
    return 1;
  }
  printf("sheng-slot selftest passed\n");
  return 0;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  static const struct {
    const char *dev;
    const char *marker;
  } luns[4] = {
    {"/dev/block/sda", "vbmeta_system_a"},
    {"/dev/block/sdb", "xbl_a"},
    {"/dev/block/sdc", "xbl_b"},
    {"/dev/block/sde", "boot_a"},
  };

  if (argc != 2) {
    fprintf(stderr, "usage: %s <status|a|b|--selftest>\n", argv[0]);
    return 2;
  }
  if (strcmp(argv[1], "--selftest") == 0) {
    return run_selftest();
  }

  int dry_run = (strcmp(argv[1], "status") == 0);
  char target = 0;
  if (!dry_run) {
    if (strcmp(argv[1], "a") == 0 || strcmp(argv[1], "b") == 0) {
      target = argv[1][0];
    } else {
      fprintf(stderr, "unknown mode: %s\n", argv[1]);
      return 2;
    }
  }

  int bsg = open_ufs_bsg();
  if (bsg < 0) {
    fprintf(stderr, "open ufs-bsg failed: %s\n", strerror(errno));
    return 1;
  }

  uint32_t cur_blun = 0;
  if (ufs_query_attr(bsg, UPIU_QUERY_OPCODE_READ_ATTR, QUERY_FUNC_READ, UFS_ATTR_BOOT_LU_EN, 0, &cur_blun) != 0) {
    close(bsg);
    return 1;
  }
  printf("ufs bBootLunEn: %u\n", cur_blun);
  print_sysfs_boot_lun();

  for (size_t i = 0; i < 4; i++) {
    if (process_lun(luns[i].dev, luns[i].marker, target, dry_run) != 0) {
      close(bsg);
      return 1;
    }
  }

  if (!dry_run) {
    uint32_t want_blun = (target == 'a') ? 1U : 2U;
    if (cur_blun != want_blun) {
      if (ufs_query_attr(bsg, UPIU_QUERY_OPCODE_WRITE_ATTR, QUERY_FUNC_WRITE, UFS_ATTR_BOOT_LU_EN, want_blun, NULL) != 0) {
        close(bsg);
        return 1;
      }
      uint32_t after = 0;
      if (ufs_query_attr(bsg, UPIU_QUERY_OPCODE_READ_ATTR, QUERY_FUNC_READ, UFS_ATTR_BOOT_LU_EN, 0, &after) != 0 ||
          after != want_blun) {
        fprintf(stderr, "bBootLunEn readback mismatch: got=%u want=%u\n", after, want_blun);
        close(bsg);
        return 1;
      }
      printf("ufs bBootLunEn -> %u (verified)\n", after);
    } else {
      printf("ufs bBootLunEn already %u\n", cur_blun);
    }
    print_sysfs_boot_lun();
  }

  close(bsg);
  return 0;
}
