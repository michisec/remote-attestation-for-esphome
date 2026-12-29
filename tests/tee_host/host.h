#pragma once
#include "sdkconfig.h"
#include "tee_stubs.h"

typedef struct { uint8_t *data; uint32_t size, image_len; } image_t;
typedef struct {
  // survives restarts
  bool has_key, has_ueid;
  uint8_t private_key[32], ueid[33];
  uint32_t key_flags;
  // state of this run
  image_t app, tee;
  bool mapped, random_fails;
  int random_calls, signatures, steps;
} host_t;
extern host_t host;

// SRAM of the REE at its real addresses (from the end of the TEE on), plus the registers for the runtime checks
#if CONFIG_IDF_TARGET_ESP32C5
#define SRAM_START 0x4080C400u
#define SRAM_END 0x40860000u
#elif CONFIG_IDF_TARGET_ESP32H2
#define SRAM_START 0x4080B400u
#define SRAM_END 0x40850000u
#else
#define SRAM_START 0x4080B400u
#define SRAM_END 0x40880000u
#endif
#define SRAM_SIZE (SRAM_END - SRAM_START)
extern uint8_t sram[SRAM_SIZE];
extern uint32_t mmu[256], pmp[20], vector_table, interrupt_table;
extern bool lp_ram_executable;

uint32_t _ss_att_get_abi(void);
esp_err_t _ss_att_get_tee_info(void *out, size_t size);
esp_err_t _ss_att_start(const uint8_t *nonce, size_t len);
int _ss_att_step(void);
esp_err_t _ss_att_finish(uint8_t *out, size_t cap, size_t *len);
esp_err_t _ss_att_get_identity(uint8_t *out, size_t cap, size_t *len);
esp_err_t _ss_att_get_finding(void *out, size_t size);
