#include "att_modules.h"

static esp_err_t start(att_hash_ctx_t *ctx) {
  psa_hash_abort(&ctx->op);
  return psa_hash_setup(&ctx->op, PSA_ALG_SHA_256) == PSA_SUCCESS ? ESP_OK : ESP_FAIL;
}

static esp_err_t update(att_hash_ctx_t *ctx, const void *data, size_t len) {
  return psa_hash_update(&ctx->op, data, len) == PSA_SUCCESS ? ESP_OK : ESP_FAIL;
}

static esp_err_t finish(att_hash_ctx_t *ctx, uint8_t digest[ATT_HASH_SIZE]) {
  size_t len = 0;
  psa_status_t status = psa_hash_finish(&ctx->op, digest, ATT_HASH_SIZE, &len);
  return status == PSA_SUCCESS && len == ATT_HASH_SIZE ? ESP_OK : ESP_FAIL;
}

const att_hash_t att_hash = {start, update, finish};
