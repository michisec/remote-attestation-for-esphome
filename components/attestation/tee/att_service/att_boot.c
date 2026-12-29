// Entry point into TEE startup.
#include "att_config.h"
#include "att_device.h"
#include "att_hw.h"

// ESP-IDF calls this once. Everything is initialized and the app is mapped, but the REE is not running yet.
esp_err_t __real_esp_tee_flash_set_running_ree_partition(uint32_t paddr);

esp_err_t __wrap_esp_tee_flash_set_running_ree_partition(uint32_t paddr) {
  const esp_err_t err = __real_esp_tee_flash_set_running_ree_partition(paddr);
  if (err != ESP_OK) {
    return err;
  }
  att_device_boot();
#if ATT_RUNTIME
  att_hw_boot();
#endif
  return ESP_OK;
}
