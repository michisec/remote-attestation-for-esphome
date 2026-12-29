#include "att_device.h"

#include <string.h>

#include "esp_cpu.h"
#include "esp_efuse.h"
#include "esp_efuse_table.h"
#include "esp_tee.h"
#include "nvs.h"
#include "sdkconfig.h"

#define NVS_NAMESPACE "esphome_att"  // separate from the key storage, not reachable for the REE
#define NVS_UEID "ueid"

// The TEE's random number generator (CTR-DRBG) is initialized at boot. By then the bootloader has
// already switched off the entropy source, and the radio is not running yet. According to the IDF docs
// the hardware RNG is only pseudo-random in this phase. The DRBG fetches new entropy after 1024 requests.
// We force that here when the first request arrives, i.e. with the network active.
#define RESEED_INTERVAL 1024
#define SEED_CALLS_PER_STEP 64

esp_err_t att_seed_step(bool *done) {
  static uint32_t calls;
  for (int i = 0; i < SEED_CALLS_PER_STEP && calls <= RESEED_INTERVAL; i++, calls++) {
    uint8_t unused;
    if (psa_generate_random(&unused, sizeof(unused)) != PSA_SUCCESS) {
      return ESP_FAIL;
    }
  }
  *done = calls > RESEED_INTERVAL;
  return ESP_OK;
}

static uint8_t s_bootseed[ATT_BOOTSEED_SIZE];
static bool s_booted;

// The entropy is weak at this point, see above. That is enough here: the boot seed only has to differ
// from the other boots, it is public and no secret depends on it.
void att_device_boot(void) { s_booted = psa_generate_random(s_bootseed, sizeof(s_bootseed)) == PSA_SUCCESS; }

static esp_err_t load_ueid(uint8_t ueid[ATT_UEID_SIZE]) {
  nvs_handle_t nvs;
  esp_err_t err = nvs_open_from_partition(ESP_TEE_SEC_STG_PART_LABEL, NVS_NAMESPACE, NVS_READWRITE, &nvs);
  if (err != ESP_OK) {
    return err;
  }
  size_t len = ATT_UEID_SIZE;
  err = nvs_get_blob(nvs, NVS_UEID, ueid, &len);
  if (err == ESP_ERR_NVS_NOT_FOUND) {
    ueid[0] = 0x01;  // type RAND
    err = psa_generate_random(ueid + 1, ATT_UEID_SIZE - 1) == PSA_SUCCESS ? ESP_OK : ESP_FAIL;
    if (err == ESP_OK) {
      err = nvs_set_blob(nvs, NVS_UEID, ueid, ATT_UEID_SIZE);
    }
    if (err == ESP_OK) {
      err = nvs_commit(nvs);
    }
  } else if (err == ESP_OK && len != ATT_UEID_SIZE) {
    err = ESP_ERR_INVALID_SIZE;
  }
  nvs_close(nvs);
  return err;
}

esp_err_t att_provision(uint8_t ueid[ATT_UEID_SIZE], uint8_t bootseed[ATT_BOOTSEED_SIZE]) {
  if (!s_booted) {
    return ESP_ERR_INVALID_STATE;
  }
  memcpy(bootseed, s_bootseed, ATT_BOOTSEED_SIZE);
  esp_err_t err = load_ueid(ueid);
  return err == ESP_OK ? att_signer.provision() : err;
}

// Values as in RFC 9711, 4.2.9. The weaker one if in doubt, we cannot prove 2 and 3.
static uint8_t debug_status(void) {
  if (esp_cpu_dbgr_is_attached()) {
    return 0;
  }
#if CONFIG_IDF_TARGET_ESP32C5 || CONFIG_IDF_TARGET_ESP32H2  // ESP-IDF does not offer DIS_USB_SERIAL_JTAG there
  const bool usb_off = esp_efuse_read_field_bit(ESP_EFUSE_DIS_USB_JTAG);
#else
  const bool usb_off =
      esp_efuse_read_field_bit(ESP_EFUSE_DIS_USB_JTAG) || esp_efuse_read_field_bit(ESP_EFUSE_DIS_USB_SERIAL_JTAG);
#endif
  const bool pad_off = esp_efuse_read_field_bit(ESP_EFUSE_DIS_PAD_JTAG);
  const bool download_off =
      esp_efuse_read_field_bit(ESP_EFUSE_DIS_DOWNLOAD_MODE) || esp_efuse_read_field_bit(ESP_EFUSE_ENABLE_SECURITY_DOWNLOAD);
  if (usb_off && pad_off && download_off) {
    return 4;
  }
  size_t soft_disable_bits = 0;
  const bool soft_off = esp_efuse_read_field_cnt(ESP_EFUSE_SOFT_DIS_JTAG, &soft_disable_bits) == ESP_OK &&
                        soft_disable_bits % 2 == 1;
  return usb_off && (pad_off || soft_off) ? 1 : 0;
}

void att_read_hardening(att_evidence_t *e) {
  size_t crypt_bits = 0, version_bits = 0;
  esp_efuse_read_field_cnt(ESP_EFUSE_SPI_BOOT_CRYPT_CNT, &crypt_bits);
  esp_efuse_read_field_cnt(ESP_EFUSE_SECURE_VERSION, &version_bits);
  e->secure_boot = esp_efuse_read_field_bit(ESP_EFUSE_SECURE_BOOT_EN);
  e->flash_encryption = crypt_bits % 2 == 1;
  e->secure_version = version_bits;
  e->debug_status = debug_status();
}
