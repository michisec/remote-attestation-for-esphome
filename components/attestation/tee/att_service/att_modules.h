#pragma once
// Interfaces of the exchangeable modules. The build makes the selection (att_config.h and
// att_config.cmake from the YAML). There is nothing to choose at runtime.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "psa/crypto.h"

#define ATT_HASH_SIZE 32
#define ATT_UEID_SIZE 7  // type and MAC address
#define ATT_OEMID_SIZE 16
#define ATT_BOOTSEED_SIZE 16
#define ATT_SIGNATURE_SIZE 64  // ES256

// --- hash ---
typedef struct {
  psa_hash_operation_t op;
} att_hash_ctx_t;

typedef struct {
  esp_err_t (*start)(att_hash_ctx_t *ctx);
  esp_err_t (*update)(att_hash_ctx_t *ctx, const void *data, size_t len);
  esp_err_t (*finish)(att_hash_ctx_t *ctx, uint8_t digest[ATT_HASH_SIZE]);
} att_hash_t;

extern const att_hash_t att_hash;

// --- signer ---
typedef struct {
  int cose_alg;
  const char *profile_uri;
  // Creates the key if it is missing. Fails if it does not belong to the TEE alone.
  esp_err_t (*provision)(void);
  // Required parameters of the COSE_Key, deterministically encoded. Their SHA-256 is the kid (RFC 9679).
  esp_err_t (*cose_key)(uint8_t *out, size_t cap, size_t *len);
  esp_err_t (*sign)(const uint8_t digest[ATT_HASH_SIZE], uint8_t signature[ATT_SIGNATURE_SIZE]);
} att_signer_t;

extern const att_signer_t att_signer;

// --- encryption --- Place for COSE_Encrypt0, not implemented yet (encryption: none).
typedef struct {
  esp_err_t (*encrypt)(uint8_t *token, size_t cap, size_t *len);
} att_encryption_t;

// --- collector ---
typedef struct {
  uint8_t app[ATT_HASH_SIZE];
  uint8_t tee[ATT_HASH_SIZE];
} att_measurements_t;

// A measurement runs in short steps so that the REE can keep working in between.
typedef struct {
  esp_err_t (*start)(void);
  esp_err_t (*step)(att_measurements_t *out, bool *done);
} att_collector_t;

extern const att_collector_t att_collect_app_hash;
extern const att_collector_t att_collect_tee_hash;
