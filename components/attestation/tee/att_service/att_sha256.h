#pragma once
// SHA-256 in software (mbedTLS). A TEE interrupt must not use the hardware: the REE could be
// in the middle of its own computation, whose intermediate state is in the registers.
#include <stddef.h>
#include <stdint.h>

typedef struct {
  uint32_t state[32];  // room for mbedtls_sha256_context, checked in att_sha256.c
} att_sha256_t;

void att_sha256_start(att_sha256_t *ctx);
void att_sha256_update(att_sha256_t *ctx, const void *data, size_t len);
void att_sha256_finish(att_sha256_t *ctx, uint8_t digest[32]);
