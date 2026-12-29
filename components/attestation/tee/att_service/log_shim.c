// ESPHome builds with Log V2 and CONFIG_LOG_API_CONSTRAINED_ENV_SAFE=n. The log component
// then expects two symbols that ESP-IDF does not compile for the TEE build.
#include <stdbool.h>

#include "esp_attr.h"
#include "esp_log.h"
#include "esp_rom_sys.h"

vprintf_like_t esp_log_vprint_func = &esp_rom_vprintf;

bool IRAM_ATTR esp_log_is_tag_loggable(esp_log_level_t level, const char *tag) {
  (void) tag;
  return level <= CONFIG_SECURE_TEE_LOG_LEVEL;
}
