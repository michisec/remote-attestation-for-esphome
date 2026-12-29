#include "att_runtime.h"
#include "esp_tee_flash.h"
#include "image_hash.h"

static void compare_policy(const uint8_t *app) { att_runtime_compare_policy(app + ATT_POLICY_FLASH_OFFSET); }

static esp_err_t start(void) {
  const esp_partition_info_t *app = esp_tee_flash_get_running_ree_partition();
  return app->magic == ESP_PARTITION_MAGIC ? att_image_hash_start(app, compare_policy) : ESP_ERR_NOT_FOUND;
}

static esp_err_t step(att_measurements_t *out, bool *done) { return att_image_hash_step(out->app, done); }

const att_collector_t att_collect_app_hash = {start, step};
