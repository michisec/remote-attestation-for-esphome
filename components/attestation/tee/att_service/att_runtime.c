#include "att_runtime.h"

#include <stdlib.h>
#include <string.h>

#include "att_config.h"
#include "att_hw.h"
#include "att_sha256.h"
#include "esp_attr.h"

#define TICK_IDLE_MS 100  // This way the timer does not reveal to the REE when the next check comes.
#define TICK_RUN_MS 2     // Pause between the steps of a run

static const att_check_t *const CHECKS[] = {ATT_CHECKS NULL};

// Checks that are not selected stay like this.
#define ABSENT_ALL {ATT_ABSENT, ATT_ABSENT, ATT_ABSENT, ATT_ABSENT}
att_runtime_state_t att_runtime = {.checks = ABSENT_ALL};

static struct {
  const att_policy_t *policy;
  bool policy_changed;
  bool active;
  uint8_t check;  // Position in CHECKS
  uint32_t step;
  uint8_t results[ATT_CHECK_COUNT];
  uint8_t secret[ATT_HASH_SIZE];
  uint32_t interval_count;
  uint64_t deadline_ms;
} s = {.results = ABSENT_ALL};

att_finding_t att_last_finding = {.check = ATT_NO_FINDING};

void att_runtime_finding(uint32_t address, uint32_t found) {
  att_last_finding = (att_finding_t) {.check = CHECKS[s.check]->index, .address = address, .found = found};
}

void att_runtime_set_policy(const void *flash, uint32_t size) {
  att_policy_t head;
  memcpy(&head, flash, sizeof(head));
  if (head.magic != ATT_POLICY_MAGIC || head.size > size || head.size > ATT_POLICY_MAX_SIZE || head.size < sizeof(head)) {
    return;
  }
  // Limit each one so that the sum cannot overflow.
  if (head.list_count > ATT_POLICY_MAX_SIZE || head.task_count > ATT_POLICY_MAX_SIZE ||
      head.vptr_count > ATT_POLICY_MAX_SIZE || head.array_count > ATT_POLICY_MAX_SIZE ||
      head.size != sizeof(head) + 4 * (head.list_count + head.task_count) + 8 * (head.vptr_count + head.array_count)) {
    return;
  }
  att_policy_t *copy = malloc(head.size);
  if (copy != NULL) {
    memcpy(copy, flash, head.size);
    s.policy = copy;
  }
}

void att_runtime_compare_policy(const uint8_t *flash) {
  s.policy_changed |= s.policy != NULL && memcmp(flash, s.policy, s.policy->size) != 0;
}

void att_runtime_seed(const uint8_t secret[ATT_HASH_SIZE]) { memcpy(s.secret, secret, ATT_HASH_SIZE); }

void att_runtime_begin(void) {
  s.active = true;
  s.check = 0;
  s.step = 0;
}

// chain_n = SHA-256(chain_(n-1) || n || results), see docs/eat-profile.md
static void finish_run(void) {
  s.active = false;
  att_runtime_state_t *r = &att_runtime;
  const uint32_t n = ++r->counter;
  uint8_t record[4 + ATT_CHECK_COUNT] = {n >> 24, n >> 16, n >> 8, n};
  for (int i = 0; i < ATT_CHECK_COUNT; i++) {
    r->checks[i] = record[4 + i] = s.results[i];
    r->violations[i] += s.results[i] == ATT_FAIL;
  }
  att_sha256_t ctx;
  att_sha256_start(&ctx);
  att_sha256_update(&ctx, r->chain, sizeof(r->chain));
  att_sha256_update(&ctx, record, sizeof(record));
  att_sha256_finish(&ctx, r->chain);
}

bool att_runtime_step(void) {
  if (!s.active) {
    return true;
  }
  const att_check_t *c = CHECKS[s.check];
  if (c == NULL) {
    finish_run();
    return true;
  }
  bool done = true;
  uint8_t result = ATT_SUCCESS;
  if (c->needs_policy && s.policy == NULL) {
    result = ATT_NOT_RUN;
  } else if (c->needs_policy && s.policy_changed) {
    att_runtime_finding(ATT_POLICY_FLASH_OFFSET, 0);
    result = ATT_FAIL;
  } else if (!c->step(s.policy, s.step, &done)) {
    result = ATT_FAIL;
    done = true;
  }
  if (!done) {
    s.step++;
    return false;
  }
  s.results[c->index] = result;
  s.step = 0;
  s.check++;
  if (CHECKS[s.check] != NULL) {
    return false;
  }
  finish_run();
  return true;
}

#if ATT_RUNTIME
bool IRAM_ATTR att_runtime_scheduler_suspended(void) {
  if (s.policy == NULL) {
    return false;
  }
  const volatile uint32_t *flag = att_hw_ree(s.policy->scheduler_suspended, sizeof(uint32_t));
  return flag == NULL || *flag != 0;
}

// Random interval from SHA-256(secret || n). The hardware generator and AES are off limits in the interrupt,
// because the REE could be using them right now.
static uint32_t next_interval(void) {
  uint8_t digest[ATT_HASH_SIZE];
  uint32_t random;
  att_sha256_t ctx;
  att_sha256_start(&ctx);
  att_sha256_update(&ctx, s.secret, sizeof(s.secret));
  att_sha256_update(&ctx, &s.interval_count, sizeof(s.interval_count));
  att_sha256_finish(&ctx, digest);
  s.interval_count++;
  memcpy(&random, digest, sizeof(random));
  const uint64_t span = ATT_INTERVAL_MAX_MS - ATT_INTERVAL_MIN_MS + 1;
  return ATT_INTERVAL_MIN_MS + (uint32_t) ((random * span) >> 32);
}

void att_runtime_reset_clock(void) { s.deadline_ms = next_interval(); }

uint32_t att_runtime_tick(uint64_t now_ms) {
  if (now_ms >= s.deadline_ms) {
    // Continue from the due time, otherwise delays add up. Start over after a long pause.
    s.deadline_ms += next_interval();
    if (s.deadline_ms <= now_ms) {
      s.deadline_ms = now_ms + next_interval();
    }
    if (!s.active) {
      att_runtime_begin();
    }
  }
  if (s.active) {
    att_runtime_step();
  }
  return s.active ? TICK_RUN_MS : TICK_IDLE_MS;
}
#endif
