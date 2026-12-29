#include "att_device.h"

#include <string.h>

#include "esp_cpu.h"
#include "esp_efuse.h"
#include "esp_efuse_table.h"
#include "esp_tee.h"
#include "sdkconfig.h"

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

// Type EUI (RFC 9711, 4.2.1.1) with the MAC address from the factory. Read directly from the eFuse, because
// the functions of ESP-IDF can return a changed address or one with 8 bytes.
static esp_err_t read_ueid(uint8_t ueid[ATT_UEID_SIZE]) {
  ueid[0] = 0x02;
  return esp_efuse_read_field_blob(ESP_EFUSE_MAC, ueid + 1, (ATT_UEID_SIZE - 1) * 8);
}

esp_err_t att_provision(uint8_t ueid[ATT_UEID_SIZE], uint8_t bootseed[ATT_BOOTSEED_SIZE]) {
  if (!s_booted) {
    return ESP_ERR_INVALID_STATE;
  }
  memcpy(bootseed, s_bootseed, ATT_BOOTSEED_SIZE);
  esp_err_t err = read_ueid(ueid);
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
