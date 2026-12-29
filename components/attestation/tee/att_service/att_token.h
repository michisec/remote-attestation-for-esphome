#pragma once
#include "att_modules.h"
#include "att_runtime.h"

typedef struct {
  uint8_t nonce[32];
  uint8_t ueid[ATT_UEID_SIZE];
  uint8_t bootseed[ATT_BOOTSEED_SIZE];
  att_measurements_t measurements;
  bool secure_boot;
  uint8_t debug_status;
  bool flash_encryption;
  uint32_t secure_version;
} att_evidence_t;

// Everything except the signature needs at most 700 bytes.
#define ATT_TOKEN_BUFFER_SIZE (704 + ATT_SIGNATURE_SIZE)

// Encodes and signs a token as described in docs/eat-profile.md.
esp_err_t att_token_build(const att_evidence_t *e, uint8_t *out, size_t cap, size_t *len);
