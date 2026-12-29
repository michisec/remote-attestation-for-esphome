#pragma once
// Replacement for the ESP-IDF APIs used by the TEE code. The crypto comes from OpenSSL.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef int esp_err_t;
enum {
  ESP_OK = 0, ESP_FAIL = -1, ESP_ERR_NO_MEM = 0x101, ESP_ERR_INVALID_ARG = 0x102, ESP_ERR_INVALID_STATE = 0x103,
  ESP_ERR_INVALID_SIZE = 0x104, ESP_ERR_NOT_FOUND = 0x105, ESP_ERR_NOT_SUPPORTED = 0x106, ESP_ERR_INVALID_RESPONSE = 0x108, ESP_ERR_NVS_NOT_FOUND = 0x1102,
};
#define ESP_FAULT_ASSERT(c) do { if (!(c)) __builtin_trap(); } while (0)

// On the host, REE memory is exactly this array. Everything else counts as TEE memory.
extern uint8_t ree_memory[4096];
static inline bool esp_tee_buf_in_ree(const void *p, size_t len) {
  uintptr_t start = (uintptr_t) p, low = (uintptr_t) ree_memory;
  if (len == 0 || len > SIZE_MAX - start) return false;
  return start >= low && start + len <= low + sizeof(ree_memory);
}
#define ESP_TEE_SEC_STG_PART_LABEL "secure_storage"

// PSA
typedef int32_t psa_status_t;
typedef struct { void *md; } psa_hash_operation_t;
#define PSA_SUCCESS 0
#define PSA_ALG_SHA_256 1
psa_status_t psa_hash_setup(psa_hash_operation_t *op, int alg);
psa_status_t psa_hash_update(psa_hash_operation_t *op, const uint8_t *data, size_t len);
psa_status_t psa_hash_finish(psa_hash_operation_t *op, uint8_t *out, size_t cap, size_t *len);
psa_status_t psa_hash_abort(psa_hash_operation_t *op);
psa_status_t psa_generate_random(uint8_t *out, size_t len);

// Secure Storage
#define SEC_STORAGE_FLAG_TEE_ONLY 2
typedef enum { ESP_SEC_STG_KEY_ECDSA_SECP256R1 = 1 } esp_tee_sec_storage_type_t;
typedef struct { const char *id; esp_tee_sec_storage_type_t type; uint32_t flags; } esp_tee_sec_storage_key_cfg_t;
typedef struct { uint8_t pub_x[32], pub_y[32]; } esp_tee_sec_storage_ecdsa_pubkey_t;
typedef struct { uint8_t signature[64]; } esp_tee_sec_storage_ecdsa_sign_t;
bool esp_tee_sec_storage_is_key_tee_owned(const char *id);
esp_err_t esp_tee_sec_storage_clear_key(const char *id);
esp_err_t esp_tee_sec_storage_gen_key(const esp_tee_sec_storage_key_cfg_t *cfg);
esp_err_t esp_tee_sec_storage_ecdsa_get_pubkey(const esp_tee_sec_storage_key_cfg_t *cfg, esp_tee_sec_storage_ecdsa_pubkey_t *out);
esp_err_t esp_tee_sec_storage_ecdsa_sign(const esp_tee_sec_storage_key_cfg_t *cfg, const uint8_t *hash, size_t len,
                                         esp_tee_sec_storage_ecdsa_sign_t *out);

// NVS
typedef int nvs_handle_t;
enum { NVS_READWRITE };
esp_err_t nvs_open_from_partition(const char *part, const char *ns, int mode, nvs_handle_t *out);
esp_err_t nvs_get_blob(nvs_handle_t h, const char *key, void *out, size_t *len);
esp_err_t nvs_set_blob(nvs_handle_t h, const char *key, const void *data, size_t len);
esp_err_t nvs_commit(nvs_handle_t h);
void nvs_close(nvs_handle_t h);

// Flash
#define ESP_PARTITION_MAGIC 0x50AA
#define PART_TYPE_APP 0
#define PART_SUBTYPE_TEE_0 0x30
#define PART_SUBTYPE_TEE_1 0x31
typedef struct { uint32_t offset, size; } esp_partition_pos_t;
typedef struct { uint16_t magic; uint8_t type, subtype; esp_partition_pos_t pos; uint8_t label[16]; uint32_t flags; } esp_partition_info_t;
typedef struct { uint32_t start_addr, image_len; } esp_image_metadata_t;
esp_partition_info_t *esp_tee_flash_get_running_ree_partition(void);
esp_err_t esp_tee_flash_find_partition(uint8_t type, uint8_t subtype, const char *label, esp_partition_info_t *out);
bool esp_tee_flash_check_paddr_in_active_tee_part(size_t paddr);
esp_err_t esp_image_get_metadata(const esp_partition_pos_t *pos, esp_image_metadata_t *meta);
const void *esp_tee_flash_mmap(uint32_t addr, uint32_t size);
void esp_tee_flash_munmap(const void *p);

// eFuses: read only. Any write access would be a linker error.
typedef enum {
  FUSE_DIS_USB_JTAG, FUSE_DIS_USB_SERIAL_JTAG, FUSE_DIS_PAD_JTAG, FUSE_DIS_DOWNLOAD_MODE, FUSE_ENABLE_SECURITY_DOWNLOAD,
  FUSE_SOFT_DIS_JTAG, FUSE_SPI_BOOT_CRYPT_CNT, FUSE_SECURE_VERSION, FUSE_SECURE_BOOT_EN, FUSE_COUNT
} fuse_t;
extern size_t fuses[FUSE_COUNT];  // number of set bits
#define ESP_EFUSE_DIS_USB_JTAG FUSE_DIS_USB_JTAG
#define ESP_EFUSE_DIS_USB_SERIAL_JTAG FUSE_DIS_USB_SERIAL_JTAG
#define ESP_EFUSE_DIS_PAD_JTAG FUSE_DIS_PAD_JTAG
#define ESP_EFUSE_DIS_DOWNLOAD_MODE FUSE_DIS_DOWNLOAD_MODE
#define ESP_EFUSE_ENABLE_SECURITY_DOWNLOAD FUSE_ENABLE_SECURITY_DOWNLOAD
#define ESP_EFUSE_SOFT_DIS_JTAG FUSE_SOFT_DIS_JTAG
#define ESP_EFUSE_SPI_BOOT_CRYPT_CNT FUSE_SPI_BOOT_CRYPT_CNT
#define ESP_EFUSE_SECURE_VERSION FUSE_SECURE_VERSION
#define ESP_EFUSE_SECURE_BOOT_EN FUSE_SECURE_BOOT_EN
static inline bool esp_efuse_read_field_bit(fuse_t f) { return fuses[f] != 0; }
static inline esp_err_t esp_efuse_read_field_cnt(fuse_t f, size_t *n) { *n = fuses[f]; return ESP_OK; }
extern bool debugger_attached;
static inline bool esp_cpu_dbgr_is_attached(void) { return debugger_attached; }

typedef struct { uint8_t app_elf_sha256[32]; } esp_app_desc_t;
const esp_app_desc_t *esp_app_get_description(void);
