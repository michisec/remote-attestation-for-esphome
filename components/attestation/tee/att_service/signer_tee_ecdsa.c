// ES256 with a key in the TEE's Secure Storage.
#include <string.h>

#include "att_cbor.h"
#include "att_config.h"
#include "att_modules.h"
#include "esp_tee_sec_storage.h"

static const esp_tee_sec_storage_key_cfg_t KEY = {
    .id = ATT_KEY_ID,
    .type = ESP_SEC_STG_KEY_ECDSA_SECP256R1,
    .flags = SEC_STORAGE_FLAG_TEE_ONLY,
};

// Without the TEE-only flag the REE could use the key through the standard services.
// It could also have created a key with this name itself in order to plant it.
static esp_err_t check_owner(void) {
  return esp_tee_sec_storage_is_key_tee_owned(KEY.id) ? ESP_OK : ESP_ERR_INVALID_STATE;
}

static esp_err_t provision(void) {
  esp_tee_sec_storage_ecdsa_pubkey_t pub;
  if (check_owner() == ESP_OK) {
    return esp_tee_sec_storage_ecdsa_get_pubkey(&KEY, &pub);
  }
  // If the key is missing, clear_key reports ESP_ERR_NOT_FOUND. A planted one is deleted.
  esp_tee_sec_storage_clear_key(KEY.id);
  esp_err_t err = esp_tee_sec_storage_gen_key(&KEY);
  return err == ESP_OK ? check_owner() : err;
}

static esp_err_t cose_key(uint8_t *out, size_t cap, size_t *len) {
  esp_tee_sec_storage_ecdsa_pubkey_t pub;
  esp_err_t err = check_owner();
  if (err == ESP_OK) {
    err = esp_tee_sec_storage_ecdsa_get_pubkey(&KEY, &pub);
  }
  if (err != ESP_OK) {
    return err;
  }
  att_cbor_t w = {.buf = out, .cap = cap};
  att_cbor_map(&w, 4);
  att_cbor_int(&w, 1), att_cbor_int(&w, 2);   // kty: EC2
  att_cbor_int(&w, -1), att_cbor_int(&w, 1);  // crv: P-256
  att_cbor_int(&w, -2), att_cbor_bytes(&w, pub.pub_x, 32);
  att_cbor_int(&w, -3), att_cbor_bytes(&w, pub.pub_y, 32);
  *len = w.len;
  return w.overflow ? ESP_ERR_INVALID_SIZE : ESP_OK;
}

static esp_err_t sign(const uint8_t digest[ATT_HASH_SIZE], uint8_t signature[ATT_SIGNATURE_SIZE]) {
  esp_tee_sec_storage_ecdsa_sign_t out;
  esp_err_t err = check_owner();
  if (err == ESP_OK) {
    err = esp_tee_sec_storage_ecdsa_sign(&KEY, digest, ATT_HASH_SIZE, &out);
  }
  if (err == ESP_OK) {
    memcpy(signature, out.signature, ATT_SIGNATURE_SIZE);  // r || s, as COSE requires
  }
  return err;
}

const att_signer_t att_signer = {
    .cose_alg = -7,
    .profile_uri = "https://github.com/michisec/remote-attestation-verifier/eat-profile/es256-v1",
    .provision = provision,
    .cose_key = cose_key,
    .sign = sign,
};
