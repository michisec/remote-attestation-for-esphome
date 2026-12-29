#include "esp_tee_flash.h"
#include "image_hash.h"

static esp_err_t start(void) {
  // Do not ask otadata: after an update it already points to the other slot before the restart.
  for (uint8_t subtype = PART_SUBTYPE_TEE_0; subtype <= PART_SUBTYPE_TEE_1; subtype++) {
    esp_partition_info_t part;
    if (esp_tee_flash_find_partition(PART_TYPE_APP, subtype, NULL, &part) == ESP_OK &&
        esp_tee_flash_check_paddr_in_active_tee_part(part.pos.offset)) {
      return att_image_hash_start(&part, NULL);
    }
  }
  return ESP_ERR_NOT_FOUND;
}

static esp_err_t step(att_measurements_t *out, bool *done) { return att_image_hash_step(out->tee, done); }

const att_collector_t att_collect_tee_hash = {start, step};
