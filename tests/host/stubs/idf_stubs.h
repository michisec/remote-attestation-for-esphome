#pragma once
// Minimal replacement for the IDF and ESPHome APIs used in tee_update.cpp.
#include <cstddef>
#include <cstdint>
#include <cstdio>

using esp_err_t = int;
enum { ESP_OK = 0, ESP_FAIL = -1, ESP_ERR_INVALID_STATE = 0x103, ESP_ERR_NOT_FOUND = 0x105, ESP_ERR_INVALID_VERSION = 0x10A };

struct esp_partition_t { uint32_t address, size; };
struct esp_partition_pos_t { uint32_t offset, size; };
struct esp_image_metadata_t { uint32_t start_addr, image_len; };

esp_err_t esp_partition_read(const esp_partition_t *p, size_t off, void *dst, size_t len);
esp_err_t esp_image_get_metadata(const esp_partition_pos_t *p, esp_image_metadata_t *m);
uint32_t esp_tee_service_call(int argc, ...);
uint32_t esp_tee_service_call_with_noniram_intr_disabled(int argc, ...);

enum { SS_ESP_TEE_OTA_BEGIN = 195, SS_ESP_TEE_OTA_WRITE, SS_ESP_TEE_OTA_END, SS_ATT_GET_ABI = 200, SS_ATT_GET_TEE_INFO };

#ifndef CONFIG_SECURE_TEE_IRAM_SIZE  // depends on the chip
#define CONFIG_SECURE_TEE_IRAM_SIZE 0x5C00
#endif
#define CONFIG_SECURE_TEE_DRAM_SIZE 0x5800
#define CONFIG_SECURE_TEE_IROM_SIZE 0x20000
#define CONFIG_SECURE_TEE_DROM_SIZE 0x10000
#define ESP_LOGE(tag, ...) (void) tag
#define ESP_LOGI(tag, ...) (void) tag
