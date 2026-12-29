#include "att_token.h"

#include <string.h>

#include "att_cbor.h"
#include "att_config.h"

static const char *const CHECK_NAMES[ATT_CHECK_COUNT] = ATT_CHECK_NAMES;
static const uint8_t OEMID[ATT_OEMID_SIZE] = ATT_OEMID;

// [295, bstr .cbor measured-component] (RFC 10013)
static void measurement(att_cbor_t *w, const char *name, const uint8_t digest[ATT_HASH_SIZE]) {
  uint8_t buf[64];
  att_cbor_t c = {.buf = buf, .cap = sizeof(buf)};
  att_cbor_map(&c, 2);
  att_cbor_int(&c, 1), att_cbor_array(&c, 1), att_cbor_text(&c, name);
  att_cbor_int(&c, 2), att_cbor_array(&c, 2), att_cbor_int(&c, 1), att_cbor_bytes(&c, digest, ATT_HASH_SIZE);

  att_cbor_array(w, 2);
  att_cbor_int(w, 295);
  att_cbor_bytes(w, buf, c.len);
  w->overflow |= c.overflow;
}

// Violations since boot. Text keys in the same encoding are sorted by length, then alphabetically.
static void violations(att_cbor_t *w) {
  static const uint8_t ORDER[ATT_CHECK_COUNT] = {ATT_CHECK_MMU, ATT_CHECK_IRAM, ATT_CHECK_TASKS, ATT_CHECK_VTABLES};
  int count = 0;
  for (int i = 0; i < ATT_CHECK_COUNT; i++) {
    count += att_runtime.violations[i] != 0;
  }
  att_cbor_map(w, count);
  for (int i = 0; i < ATT_CHECK_COUNT; i++) {
    if (att_runtime.violations[ORDER[i]] != 0) {
      att_cbor_text(w, CHECK_NAMES[ORDER[i]]), att_cbor_uint(w, att_runtime.violations[ORDER[i]]);
    }
  }
}

static void claims(att_cbor_t *w, const att_evidence_t *e) {
  // Keys in ascending order as in RFC 8949, section 4.2.1
  att_cbor_map(w, 14);
  att_cbor_int(w, 10), att_cbor_bytes(w, e->nonce, sizeof(e->nonce));
  att_cbor_int(w, 256), att_cbor_bytes(w, e->ueid, sizeof(e->ueid));
  att_cbor_int(w, 258), att_cbor_bytes(w, OEMID, sizeof(OEMID));
  att_cbor_int(w, 262), att_cbor_bool(w, e->secure_boot);
  att_cbor_int(w, 263), att_cbor_uint(w, e->debug_status);
  att_cbor_int(w, 265), att_cbor_text(w, att_signer.profile_uri);
  att_cbor_int(w, 268), att_cbor_bytes(w, e->bootseed, sizeof(e->bootseed));
  att_cbor_int(w, 273), att_cbor_array(w, 2);
  measurement(w, "app", e->measurements.app);
  measurement(w, "tee", e->measurements.tee);
  att_cbor_int(w, 274), att_cbor_array(w, 1), att_cbor_array(w, 2);
  att_cbor_text(w, "esphome-tee");
  att_cbor_array(w, ATT_CHECK_COUNT);
  for (int i = 0; i < ATT_CHECK_COUNT; i++) {
    att_cbor_array(w, 2), att_cbor_text(w, CHECK_NAMES[i]), att_cbor_uint(w, att_runtime.checks[i]);
  }
  att_cbor_int(w, -70001), att_cbor_bool(w, e->flash_encryption);
  att_cbor_int(w, -70002), att_cbor_uint(w, e->secure_version);
  att_cbor_int(w, -70003), att_cbor_uint(w, att_runtime.counter);
  att_cbor_int(w, -70004), violations(w);
  att_cbor_int(w, -70005), att_cbor_bytes(w, att_runtime.chain, sizeof(att_runtime.chain));
}

static esp_err_t digest_parts(const att_cbor_t *parts, size_t count, uint8_t digest[ATT_HASH_SIZE]) {
  att_hash_ctx_t ctx = {0};
  esp_err_t err = att_hash.start(&ctx);
  for (size_t i = 0; i < count && err == ESP_OK; i++) {
    err = att_hash.update(&ctx, parts[i].buf, parts[i].len);
  }
  return err == ESP_OK ? att_hash.finish(&ctx, digest) : err;
}

esp_err_t att_token_build(const att_evidence_t *e, uint8_t *out, size_t cap, size_t *len) {
  uint8_t key_buf[80], protected_buf[48], tbs_buf[80];
  uint8_t digest[ATT_HASH_SIZE];

  // kid = SHA-256 of the COSE_Key (RFC 9679)
  att_cbor_t key = {.buf = key_buf, .cap = sizeof(key_buf)};
  esp_err_t err = att_signer.cose_key(key.buf, key.cap, &key.len);
  if (err == ESP_OK) {
    err = digest_parts(&key, 1, digest);
  }
  if (err != ESP_OK) {
    return err;
  }
  att_cbor_t protected = {.buf = protected_buf, .cap = sizeof(protected_buf)};
  att_cbor_map(&protected, 2);
  att_cbor_int(&protected, 1), att_cbor_int(&protected, att_signer.cose_alg);
  att_cbor_int(&protected, 4), att_cbor_bytes(&protected, digest, sizeof(digest));

  // COSE_Sign1. The payload is created right in its place. It is always 256 to 65535 bytes long,
  // so its CBOR header always has 3 bytes.
  att_cbor_t token = {.buf = out, .cap = cap};
  att_cbor_array(&token, 4);
  att_cbor_bytes(&token, protected.buf, protected.len);
  att_cbor_map(&token, 0);
  if (token.overflow || cap - token.len < 3) {
    return ESP_ERR_INVALID_SIZE;
  }
  att_cbor_t payload = {.buf = out + token.len + 3, .cap = cap - token.len - 3};
  claims(&payload, e);
  const size_t head_at = token.len;
  att_cbor_bytes_head(&token, payload.len);
  if (payload.overflow || token.len != head_at + 3) {
    return ESP_ERR_INVALID_SIZE;
  }
  const att_cbor_t signed_part = {.buf = out + head_at, .len = 3 + payload.len};
  token.len += payload.len;

  // Sig_structure (RFC 9052, 4.4): ["Signature1", protected, external_aad, payload]
  att_cbor_t tbs = {.buf = tbs_buf, .cap = sizeof(tbs_buf)};
  att_cbor_array(&tbs, 4);
  att_cbor_text(&tbs, "Signature1");
  att_cbor_bytes(&tbs, protected.buf, protected.len);
  att_cbor_bytes(&tbs, "", 0);
  if (protected.overflow || tbs.overflow) {
    return ESP_ERR_INVALID_SIZE;
  }
  uint8_t signature[ATT_SIGNATURE_SIZE];
  err = digest_parts((att_cbor_t[]) {tbs, signed_part}, 2, digest);
  if (err == ESP_OK) {
    err = att_signer.sign(digest, signature);
  }
  if (err != ESP_OK) {
    return err;
  }
  att_cbor_bytes(&token, signature, sizeof(signature));
  *len = token.len;
  return token.overflow ? ESP_ERR_INVALID_SIZE : ESP_OK;
}
