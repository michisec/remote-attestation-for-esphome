#include "att_sha256.h"

// ESP-IDF turns off the software version when it uses the hardware. Here it is compiled
// a second time unchanged, with names of its own.
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#define mbedtls_sha256_init att_mbedtls_sha256_init
#define mbedtls_sha256_free att_mbedtls_sha256_free
#define mbedtls_sha256_clone att_mbedtls_sha256_clone
#define mbedtls_sha256_starts att_mbedtls_sha256_starts
#define mbedtls_sha256_update att_mbedtls_sha256_update
#define mbedtls_sha256_finish att_mbedtls_sha256_finish
#define mbedtls_sha256 att_mbedtls_sha256
#include "tf_psa_crypto_common.h"
#undef MBEDTLS_SHA224_C
#undef MBEDTLS_SELF_TEST
#ifndef MBEDTLS_SHA256_C
#define MBEDTLS_SHA256_C
#endif
#include "sha256.c"

_Static_assert(sizeof(mbedtls_sha256_context) <= sizeof(att_sha256_t), "att_sha256_t is too small");

// The software version cannot fail with valid arguments.
void att_sha256_start(att_sha256_t *ctx) {
  mbedtls_sha256_init((mbedtls_sha256_context *) ctx);
  mbedtls_sha256_starts((mbedtls_sha256_context *) ctx, 0);
}
void att_sha256_update(att_sha256_t *ctx, const void *data, size_t len) {
  mbedtls_sha256_update((mbedtls_sha256_context *) ctx, data, len);
}
void att_sha256_finish(att_sha256_t *ctx, uint8_t digest[32]) {
  mbedtls_sha256_finish((mbedtls_sha256_context *) ctx, digest);
}
