// iram: SHA-256 over the REE code in IRAM. The CPU cannot write to it, but DMA and the LP core can.
#include <string.h>
#include <sys/param.h>

#include "att_hw.h"
#include "att_runtime.h"
#include "att_sha256.h"

#define STEP_SIZE 4096

static bool step(const att_policy_t *p, uint32_t n, bool *done) {
  static att_sha256_t hash;
  if (n == 0) {
    att_sha256_start(&hash);
  }
  const uint32_t from = p->iram_start + n * STEP_SIZE, end = p->iram_start + p->iram_size;
  const uint32_t to = MIN(from + STEP_SIZE, end);
  const uint8_t *code = att_hw_ree(from, to - from);
  if (code == NULL) {
    att_runtime_finding(from, 0);
    return false;
  }
  // Only the hole is left out, see att_policy.h.
  const uint32_t hole = MIN(MAX(p->hole_start, from), to), hole_end = MIN(MAX(p->hole_start + p->hole_size, from), to);
  att_sha256_update(&hash, code, hole - from);
  att_sha256_update(&hash, code + (hole_end - from), to - hole_end);
  *done = to == end;
  if (!*done) {
    return true;
  }
  uint8_t digest[ATT_HASH_SIZE];
  att_sha256_finish(&hash, digest);
  if (memcmp(digest, p->iram_sha256, sizeof(digest)) != 0) {
    uint32_t found;
    memcpy(&found, digest, sizeof(found));
    att_runtime_finding(p->iram_start, found);
    return false;
  }
  return true;
}

const att_check_t att_check_iram = {ATT_CHECK_IRAM, true, step};
