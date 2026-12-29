#pragma once
// Expected state for the runtime checks. Lies in the app image right behind esp_app_desc_t and is filled
// from the ELF by build_policy.py after linking. app_hash therefore covers the policy, it does not need
// a signature of its own. All addresses are absolute REE addresses.

#include <stdint.h>

#include "sdkconfig.h"

#define ATT_POLICY_MAGIC 0x50545441u  // "ATTP"
// Image header (24) + segment header (8) + esp_app_desc_t (256): distance from the start of the app partition.
#define ATT_POLICY_FLASH_OFFSET 0x120
#define ATT_POLICY_MAX_SIZE 3072

typedef struct {
  uint32_t address;
  uint32_t value;
} att_policy_pair_t;

typedef struct {
  uint32_t magic;
  uint32_t size;  // header and tables
  // iram: SHA-256 over the code in IRAM. The hole contains fields that the TEE writes at boot.
  uint32_t iram_start, iram_size;
  uint32_t hole_start, hole_size;
  uint8_t iram_sha256[32];
  // Allowed ranges for interrupt handlers: IRAM code and flash code
  uint32_t code_start[2], code_end[2];
  uint32_t vector_table;
  uint32_t handlers, handler_count;  // s_intr_handlers: {function, argument}
  // FreeRTOS
  uint32_t scheduler_suspended;
  uint32_t stack_end_offset;  // pxEndOfStack in the TCB
  // Number of entries in the tables behind it, in this order
  uint32_t list_count;   // addresses of the task lists (uint32_t)
  uint32_t task_count;   // allowed entry functions (uint32_t)
  uint32_t vptr_count;   // {address of a vtable pointer, expected value}
  uint32_t array_count;  // {array of Component*, length}
#if CONFIG_SOC_INT_CLIC_SUPPORTED
  // ESP32-C5: interrupts do not go through vector_table, the CPU fetches their entry point from this table.
  // At the end and only there, so that the format on the C6 stays the same.
  uint32_t interrupt_table;
#endif
} att_policy_t;

// Right behind the policy (from `size` on) are 4 more words for attctl and the dashboard: what the verifier
// should require from this firmware. The TEE does not read them, see build_policy.py.
