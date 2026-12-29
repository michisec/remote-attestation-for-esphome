#pragma once
#include "att_modules.h"
#include "esp_flash_partitions.h"

// Hashes the image in a partition from the first byte up to and including the appended hash.
// `first` receives the start of the image in the same step in which it is hashed. May be NULL.
esp_err_t att_image_hash_start(const esp_partition_info_t *part, void (*first)(const uint8_t *data));
esp_err_t att_image_hash_step(uint8_t digest[ATT_HASH_SIZE], bool *done);
