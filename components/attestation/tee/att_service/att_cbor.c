#include "att_cbor.h"

#include <string.h>

void att_cbor_raw(att_cbor_t *w, const void *data, size_t len) {
  if (w->overflow || len > w->cap - w->len) {
    w->overflow = true;
    return;
  }
  memcpy(w->buf + w->len, data, len);
  w->len += len;
}

static void head(att_cbor_t *w, uint8_t major, uint32_t v) {
  uint8_t b[5] = {major << 5};
  size_t n = 1;
  if (v < 24) {
    b[0] |= v;
  } else if (v <= UINT8_MAX) {
    b[0] |= 24, b[1] = v, n = 2;
  } else if (v <= UINT16_MAX) {
    b[0] |= 25, b[1] = v >> 8, b[2] = v, n = 3;
  } else {
    b[0] |= 26, b[1] = v >> 24, b[2] = v >> 16, b[3] = v >> 8, b[4] = v, n = 5;
  }
  att_cbor_raw(w, b, n);
}

void att_cbor_uint(att_cbor_t *w, uint32_t value) { head(w, 0, value); }

void att_cbor_int(att_cbor_t *w, int32_t value) {
  if (value >= 0) {
    head(w, 0, value);
  } else {
    head(w, 1, (uint32_t) (-1 - value));
  }
}

void att_cbor_bytes_head(att_cbor_t *w, size_t len) { head(w, 2, len); }

void att_cbor_bytes(att_cbor_t *w, const void *data, size_t len) {
  head(w, 2, len);
  att_cbor_raw(w, data, len);
}

void att_cbor_text(att_cbor_t *w, const char *text) {
  size_t len = strlen(text);
  head(w, 3, len);
  att_cbor_raw(w, text, len);
}

void att_cbor_array(att_cbor_t *w, uint32_t count) { head(w, 4, count); }
void att_cbor_map(att_cbor_t *w, uint32_t count) { head(w, 5, count); }
void att_cbor_bool(att_cbor_t *w, bool value) { head(w, 7, value ? 21 : 20); }
