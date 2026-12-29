#pragma once
// Runtime checks. A run consists of short steps. The TEE timer and requests drive the same
// run forward, the REE stands still during a step.
#include "att_abi.h"
#include "att_modules.h"
#include "att_policy.h"

enum { ATT_SUCCESS = 1, ATT_FAIL, ATT_NOT_RUN, ATT_ABSENT };

typedef struct {
  uint8_t index;
  bool needs_policy;
  // Step n = 0, 1, 2 ... Returns false on a deviation and reports it with att_runtime_finding().
  bool (*step)(const att_policy_t *policy, uint32_t n, bool *done);
} att_check_t;

extern const att_check_t att_check_iram;
extern const att_check_t att_check_mmu;
extern const att_check_t att_check_tasks;
extern const att_check_t att_check_vtables;

typedef struct {
  uint8_t checks[ATT_CHECK_COUNT];  // result of the last complete run
  uint32_t violations[ATT_CHECK_COUNT];
  uint32_t counter;
  uint8_t chain[ATT_HASH_SIZE];
} att_runtime_state_t;

extern att_runtime_state_t att_runtime;
extern att_finding_t att_last_finding;

// At boot, before the REE runs. After that the policy stays unchanged in the TEE.
void att_runtime_set_policy(const void *flash, uint32_t size);
// Compares the policy in flash with the one from boot. Called in the same step in which
// these bytes go into the app hash.
void att_runtime_compare_policy(const uint8_t *flash);
void att_runtime_seed(const uint8_t secret[ATT_HASH_SIZE]);

void att_runtime_begin(void);  // new run, an unfinished one is discarded
bool att_runtime_step(void);   // true: run finished, counted and in the chain
void att_runtime_reset_clock(void);
// Called by the timer. Returns the time until the next call in milliseconds.
uint32_t att_runtime_tick(uint64_t now_ms);
bool att_runtime_scheduler_suspended(void);
void att_runtime_finding(uint32_t address, uint32_t found);
