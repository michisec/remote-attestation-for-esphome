// tasks: every FreeRTOS task must have been started with an allowed function. Plus the interrupt vectors.
// The lists are in REE memory, so every pointer is checked and every loop is bounded.
#include "att_hw.h"
#include "att_runtime.h"

#define MAX_TASKS 64
#define ENTRY_OFFSET 16  // from task_entry.cpp: {function, ~function} at the upper end of the stack

typedef struct {
  uint32_t value, next, previous, owner, container;
} list_item_t;
typedef struct {
  uint32_t count, index, end_value, end_next, end_previous;
} list_t;
#define LIST_END_OFFSET 8

static bool finding(uint32_t address, uint32_t found) {
  att_runtime_finding(address, found);
  return false;
}

static bool task_allowed(const att_policy_t *p, uint32_t tcb) {
  const uint32_t *stack_end = att_hw_ree(tcb + p->stack_end_offset, sizeof(uint32_t));
  const uint32_t *entry = stack_end == NULL ? NULL : att_hw_ree(*stack_end - ENTRY_OFFSET, 2 * sizeof(uint32_t));
  if (entry == NULL || entry[1] != ~entry[0]) {
    return finding(tcb, 0);
  }
  const uint32_t *allowed = (const uint32_t *) (p + 1) + p->list_count;
  for (uint32_t i = 0; i < p->task_count; i++) {
    if (allowed[i] == entry[0]) {
      return true;
    }
  }
  return finding(tcb, entry[0]);
}

static bool list_allowed(const att_policy_t *p, uint32_t address) {
  const list_t *list = att_hw_ree(address, sizeof(list_t));
  if (list == NULL) {
    return finding(address, 0);
  }
  if (list->end_next == 0) {
    return true;  // Scheduler not started yet
  }
  uint32_t seen = 0;
  for (uint32_t at = list->end_next; at != address + LIST_END_OFFSET; seen++) {
    const list_item_t *item = att_hw_ree(at, sizeof(list_item_t));
    if (item == NULL || seen == MAX_TASKS || item->container != address) {
      return finding(address, at);
    }
    if (!task_allowed(p, item->owner)) {
      return false;
    }
    at = item->next;
  }
  return seen == list->count || finding(address, seen);
}

static bool is_code(const att_policy_t *p, uint32_t f) {
  const bool rom = f >= 0x40000000 && f < 0x40050000;  // immutable, parts of the Wi-Fi driver are there
  return rom || (f >= p->code_start[0] && f < p->code_end[0]) || (f >= p->code_start[1] && f < p->code_end[1]);
}

static bool step(const att_policy_t *p, uint32_t n, bool *done) {
  (void) n, (void) done;
  if (att_hw_ree_vector_table() != p->vector_table) {
    return finding(p->vector_table, att_hw_ree_vector_table());
  }
#if CONFIG_SOC_INT_CLIC_SUPPORTED
  if (att_hw_ree_interrupt_table() != p->interrupt_table) {
    return finding(p->interrupt_table, att_hw_ree_interrupt_table());
  }
#endif
  for (uint32_t i = 0; i < p->handler_count; i++) {
    const uint32_t address = p->handlers + 8 * i, *handler = att_hw_ree(address, sizeof(uint32_t));
    if (handler == NULL || (*handler != 0 && !is_code(p, *handler))) {
      return finding(address, handler == NULL ? 0 : *handler);
    }
  }
  const uint32_t *lists = (const uint32_t *) (p + 1);
  for (uint32_t i = 0; i < p->list_count; i++) {
    if (!list_allowed(p, lists[i])) {
      return false;
    }
  }
  return true;
}

const att_check_t att_check_tasks = {ATT_CHECK_TASKS, true, step};
