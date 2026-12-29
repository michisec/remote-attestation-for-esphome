#include "tee_update.h"

#include <algorithm>
#include <cstring>

#include <esp_image_format.h>
#include <sdkconfig.h>

#include "att_abi.h"
#include "esp_tee.h"
#include "secure_service_num.h"

#include "esphome/core/log.h"

namespace esphome::attestation {

static const char *const TAG = "attestation.update";
static constexpr uint32_t ALIGN = 0x10000;
static constexpr uint32_t SIGNATURE_SIZE = 0x2000;  // signature block and padding up to the sector

// The header ends at the first 64 KB boundary behind the image, with a signature block possibly at the second.
static bool find_header(const esp_partition_t *part, uint32_t image_len, att_bundle_header_t &hdr) {
  uint32_t end = (image_len + ALIGN - 1) / ALIGN * ALIGN;
  for (int i = 0; i < 2; i++, end += ALIGN) {
    if (end > part->size || end < image_len + sizeof(hdr))
      continue;
    if (esp_partition_read(part, end - sizeof(hdr), &hdr, sizeof(hdr)) != ESP_OK || hdr.magic != ATT_BUNDLE_MAGIC)
      continue;
    // Either a separate TEE file (offset 0) or the TEE right behind the header
    const bool plausible = hdr.tee_offset == 0 ? hdr.tee_size == 0 || hdr.tee_size <= image_len + SIGNATURE_SIZE
                                               : hdr.tee_offset == end && hdr.tee_size > 0;
    return plausible && hdr.tee_size <= part->size - hdr.tee_offset;
  }
  return false;
}

// The TEE only writes to its inactive slot and checks the image before OTA_END switches over.
static esp_err_t write_tee(const esp_partition_t *app, uint32_t offset, uint32_t size) {
  auto err = (esp_err_t) esp_tee_service_call_with_noniram_intr_disabled(1, SS_ESP_TEE_OTA_BEGIN);
  alignas(4) uint8_t buf[512];
  for (uint32_t pos = 0; err == ESP_OK && pos < size; pos += sizeof(buf)) {
    const uint32_t len = std::min<uint32_t>(sizeof(buf), size - pos);
    err = esp_partition_read(app, offset + pos, buf, len);
    if (err == ESP_OK)
      err = (esp_err_t) esp_tee_service_call_with_noniram_intr_disabled(4, SS_ESP_TEE_OTA_WRITE, pos, buf, len);
  }
  if (err == ESP_OK)
    err = (esp_err_t) esp_tee_service_call_with_noniram_intr_disabled(1, SS_ESP_TEE_OTA_END);
  return err;
}

esp_err_t apply_tee_update(const esp_partition_t *updated, UpdateKind &kind) {
  kind = UpdateKind::APP;
  const esp_partition_pos_t pos = {.offset = updated->address, .size = updated->size};
  esp_image_metadata_t meta{};
  esp_err_t err = esp_image_get_metadata(&pos, &meta);
  if (err != ESP_OK)
    return err;

  att_bundle_header_t hdr{};
  if (!find_header(updated, meta.image_len, hdr)) {
    ESP_LOGE(TAG, "Firmware without attestation, switching is only possible via USB");
    return ESP_ERR_NOT_FOUND;
  }
  if (hdr.tee_offset == 0 && hdr.tee_size > 0)
    kind = UpdateKind::TEE;
  // A different memory layout would no longer match after a rollback of the app.
  if (hdr.abi != ATT_ABI || hdr.iram_size != CONFIG_SECURE_TEE_IRAM_SIZE ||
      hdr.dram_size != CONFIG_SECURE_TEE_DRAM_SIZE || hdr.irom_size != CONFIG_SECURE_TEE_IROM_SIZE ||
      hdr.drom_size != CONFIG_SECURE_TEE_DROM_SIZE) {
    ESP_LOGE(TAG, "TEE layout or ABI changed, this update is only possible via USB");
    return ESP_ERR_INVALID_VERSION;
  }

  att_tee_info_t running{};
  err = (esp_err_t) esp_tee_service_call(3, SS_ATT_GET_TEE_INFO, &running, sizeof(running));
  if (err != ESP_OK)
    return err;
  if (memcmp(running.elf_sha256, hdr.tee_elf_sha256, sizeof(running.elf_sha256)) == 0) {
    ESP_LOGI(TAG, "TEE is already up to date");
    return ESP_OK;
  }
  if (hdr.tee_size == 0) {
    ESP_LOGE(TAG, "This app needs a newer TEE, upload esp_tee.ota.bin first");
    return ESP_ERR_INVALID_STATE;
  }
  ESP_LOGI(TAG, "Installing new TEE (%u bytes)", (unsigned) hdr.tee_size);
  return write_tee(updated, hdr.tee_offset, hdr.tee_size);
}

}  // namespace esphome::attestation
