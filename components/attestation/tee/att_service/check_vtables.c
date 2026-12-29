// vtables: every vtable pointer of the static ESPHome objects must have the value from the ELF, and ESPHome
// may only call such objects as components.
#include "att_hw.h"
#include "att_runtime.h"

static bool is_known_object(const att_policy_pair_t *vptrs, uint32_t count, uint32_t address) {
  for (uint32_t i = 0; i < count; i++) {
    if (vptrs[i].address == address) {
      return true;
    }
  }
  return false;
}

static bool step(const att_policy_t *p, uint32_t n, bool *done) {
  (void) n, (void) done;
  const att_policy_pair_t *vptrs = (const att_policy_pair_t *) ((const uint32_t *) (p + 1) + p->list_count + p->task_count);
  const att_policy_pair_t *arrays = vptrs + p->vptr_count;
  for (uint32_t i = 0; i < p->vptr_count; i++) {
    const uint32_t *found = att_hw_ree(vptrs[i].address, sizeof(uint32_t));
    // 0 means: the constructor has not run yet. A call through it would crash immediately.
    if (found == NULL || (*found != 0 && *found != vptrs[i].value)) {
      att_runtime_finding(vptrs[i].address, found == NULL ? 0 : *found);
      return false;
    }
  }
  for (uint32_t a = 0; a < p->array_count; a++) {
    for (uint32_t i = 0; i < arrays[a].value; i++) {
      const uint32_t address = arrays[a].address + 4 * i, *component = att_hw_ree(address, sizeof(uint32_t));
      if (component == NULL || (*component != 0 && !is_known_object(vptrs, p->vptr_count, *component))) {
        att_runtime_finding(address, component == NULL ? 0 : *component);
        return false;
      }
    }
  }
  return true;
}

const att_check_t att_check_vtables = {ATT_CHECK_VTABLES, true, step};
