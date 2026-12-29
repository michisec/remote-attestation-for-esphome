#pragma once
// Small CBOR writer: only definite length and Preferred Serialization (RFC 8949, 4.1).
// An overflow is remembered, nothing is written after that.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
  uint8_t *buf;
  size_t cap;
  size_t len;
  bool overflow;
} att_cbor_t;

void att_cbor_raw(att_cbor_t *w, const void *data, size_t len);
void att_cbor_int(att_cbor_t *w, int32_t value);
void att_cbor_uint(att_cbor_t *w, uint32_t value);
void att_cbor_bytes(att_cbor_t *w, const void *data, size_t len);
void att_cbor_bytes_head(att_cbor_t *w, size_t len);  // only the length, the content follows separately
void att_cbor_text(att_cbor_t *w, const char *text);
void att_cbor_array(att_cbor_t *w, uint32_t count);
void att_cbor_map(att_cbor_t *w, uint32_t count);
void att_cbor_bool(att_cbor_t *w, bool value);
