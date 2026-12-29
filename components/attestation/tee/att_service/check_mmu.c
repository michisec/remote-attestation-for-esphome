// mmu: which flash pages the REE sees and which permissions it has. Compared with the state at boot,
// which the bootloader and the TEE have set up. Every additional page is a violation, because
// the window for it is executable.
#include <stdlib.h>

#include "att_hw.h"
#include "att_runtime.h"

static uint16_t *s_pages;  // up to the last mapped page, everything behind it is free
static uint32_t s_count;
static uint32_t s_pmp[ATT_PMP_REGS];

void att_check_mmu_snapshot(void) {
  const uint32_t first = att_hw_mmu_first();
  uint32_t end = att_hw_mmu_end();
  while (end > first && att_hw_mmu_entry(end - 1) == 0) {
    end--;
  }
  s_pages = malloc((end - first) * sizeof(*s_pages));
  if (s_pages != NULL) {  // otherwise every page counts as a deviation
    s_count = end - first;
    for (uint32_t i = 0; i < s_count; i++) {
      s_pages[i] = (uint16_t) att_hw_mmu_entry(first + i);
    }
  }
  att_hw_read_pmp(s_pmp);
}

static bool step(const att_policy_t *p, uint32_t n, bool *done) {
  (void) p, (void) n, (void) done;
  const uint32_t first = att_hw_mmu_first();
  for (uint32_t i = first; i < att_hw_mmu_end(); i++) {
    const uint32_t entry = att_hw_mmu_entry(i);
    if (entry != (i - first < s_count ? s_pages[i - first] : 0)) {
      att_runtime_finding(i, entry);
      return false;
    }
  }
  uint32_t pmp[ATT_PMP_REGS];
  att_hw_read_pmp(pmp);
  for (uint32_t i = 0; i < ATT_PMP_REGS; i++) {
    if (pmp[i] != s_pmp[i]) {
      att_runtime_finding(i, pmp[i]);
      return false;
    }
  }
  if (att_hw_lp_ram_executable()) {
    att_runtime_finding(0x50000000, 0);
    return false;
  }
  return true;
}

const att_check_t att_check_mmu = {ATT_CHECK_MMU, false, step};
