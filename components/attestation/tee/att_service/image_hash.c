#include "image_hash.h"

#include <sys/param.h>

#include "esp_image_format.h"
#include "esp_tee_flash.h"

// A step stops the REE, so keep it small. Divides the 64 KB MMU page without remainder.
#define STEP_SIZE 0x2000
#define CHUNK_SIZE 1024  // like IDF's own attestation service

static struct {
  att_hash_ctx_t hash;
  uint32_t address;
  uint32_t remaining;
  void (*first)(const uint8_t *data);
} s_run;  // collectors run one after another

esp_err_t att_image_hash_start(const esp_partition_info_t *part, void (*first)(const uint8_t *data)) {
  // This only reads header and segment list to find the end of the image. We compute the hash ourselves below.
  esp_image_metadata_t meta = {0};
  esp_err_t err = esp_image_get_metadata(&part->pos, &meta);
  if (err != ESP_OK) {
    return err;
  }
  if (meta.image_len == 0 || meta.image_len > part->pos.size) {
    return ESP_ERR_INVALID_SIZE;
  }
  s_run.first = first;
  s_run.address = part->pos.offset;
  s_run.remaining = meta.image_len;
  return att_hash.start(&s_run.hash);
}

esp_err_t att_image_hash_step(uint8_t digest[ATT_HASH_SIZE], bool *done) {
  const uint32_t len = MIN(s_run.remaining, STEP_SIZE);
  // Map only for this step: the TEE has exactly one mapping, other services need it too.
  const uint8_t *data = esp_tee_flash_mmap(s_run.address, len);
  if (data == NULL) {
    return ESP_ERR_INVALID_STATE;
  }
  if (s_run.first != NULL) {
    s_run.first(data);
    s_run.first = NULL;
  }
  esp_err_t err = ESP_OK;
  for (uint32_t pos = 0; pos < len && err == ESP_OK; pos += CHUNK_SIZE) {
    err = att_hash.update(&s_run.hash, data + pos, MIN(CHUNK_SIZE, len - pos));
  }
  esp_tee_flash_munmap(data);
  s_run.address += len;
  s_run.remaining -= len;
  *done = s_run.remaining == 0;
  return err == ESP_OK && *done ? att_hash.finish(&s_run.hash, digest) : err;
}
