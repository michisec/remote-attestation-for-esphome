#include "tee_stubs.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <string.h>

#include "att_hw.h"
#include "att_sha256.h"
#include "host.h"

_Alignas(16) uint8_t ree_memory[4096];
size_t fuses[FUSE_COUNT];
bool debugger_attached;
host_t host;

// Stacks of the TEE. The linker only knows start and end, hence parts of one array.
__asm__(".bss\n.balign 4\n.globl _tee_stack_bottom, _tee_stack, _tee_intr_stack_bottom, _tee_intr_stack\n"
        "_tee_stack_bottom: .zero 4096\n_tee_stack:\n_tee_intr_stack_bottom: .zero 2048\n_tee_intr_stack:\n.previous");

psa_status_t psa_hash_setup(psa_hash_operation_t *op, int alg) {
  op->md = EVP_MD_CTX_new();
  return alg == PSA_ALG_SHA_256 && EVP_DigestInit_ex(op->md, EVP_sha256(), NULL) == 1 ? 0 : -1;
}
psa_status_t psa_hash_update(psa_hash_operation_t *op, const uint8_t *d, size_t n) {
  return EVP_DigestUpdate(op->md, d, n) == 1 ? 0 : -1;
}
psa_status_t psa_hash_abort(psa_hash_operation_t *op) {
  EVP_MD_CTX_free(op->md);
  op->md = NULL;
  return 0;
}
psa_status_t psa_hash_finish(psa_hash_operation_t *op, uint8_t *out, size_t cap, size_t *len) {
  unsigned n = 0;
  int ok = cap >= 32 && EVP_DigestFinal_ex(op->md, out, &n) == 1;
  *len = n;
  psa_hash_abort(op);
  return ok ? 0 : -1;
}
psa_status_t psa_generate_random(uint8_t *out, size_t len) {
  host.random_calls++;
  if (host.random_fails) return -1;
  return RAND_bytes(out, (int) len) == 1 ? 0 : -1;
}

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
_Static_assert(sizeof(SHA256_CTX) <= sizeof(att_sha256_t), "too small");
void att_sha256_start(att_sha256_t *ctx) { SHA256_Init((SHA256_CTX *) ctx); }
void att_sha256_update(att_sha256_t *ctx, const void *data, size_t len) { SHA256_Update((SHA256_CTX *) ctx, data, len); }
void att_sha256_finish(att_sha256_t *ctx, uint8_t digest[32]) { SHA256_Final(digest, (SHA256_CTX *) ctx); }
#pragma GCC diagnostic pop

// hardware of the runtime checks
_Alignas(16) uint8_t sram[SRAM_SIZE];
uint32_t mmu[256], pmp[20], vector_table, interrupt_table;
bool lp_ram_executable;
const void *att_hw_ree(uint32_t address, uint32_t len) {
  const bool ok = address % 4 == 0 && address >= SRAM_START && address < SRAM_START + SRAM_SIZE &&
                  len <= SRAM_START + SRAM_SIZE - address;
  return ok ? sram + (address - SRAM_START) : NULL;
}
uint32_t att_hw_mmu_first(void) { return 3; }
uint32_t att_hw_mmu_end(void) { return 252; }
uint32_t att_hw_mmu_entry(uint32_t entry) { return mmu[entry]; }
void att_hw_read_pmp(uint32_t regs[ATT_PMP_REGS]) { memcpy(regs, pmp, sizeof(pmp)); }
bool att_hw_lp_ram_executable(void) { return lp_ram_executable; }
uint32_t att_hw_ree_vector_table(void) { return vector_table; }
uint32_t att_hw_ree_interrupt_table(void) { return interrupt_table; }
void att_hw_start_timer(void) {}
uint32_t att_hw_stop_ree(void) { return 0; }
void att_hw_resume_ree(uint32_t state) { (void) state; }

// key storage with one slot
bool esp_tee_sec_storage_is_key_tee_owned(const char *id) {
  return host.has_key && strcmp(id, "att_key0") == 0 && (host.key_flags & SEC_STORAGE_FLAG_TEE_ONLY);
}
esp_err_t esp_tee_sec_storage_clear_key(const char *id) {
  (void) id;
  if (!host.has_key) return ESP_ERR_NOT_FOUND;
  host.has_key = false;
  return ESP_OK;
}
esp_err_t esp_tee_sec_storage_gen_key(const esp_tee_sec_storage_key_cfg_t *cfg) {
  if (host.has_key) return ESP_ERR_INVALID_STATE;
  EVP_PKEY *k = EVP_EC_gen("P-256");
  BIGNUM *d = NULL;
  EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_PRIV_KEY, &d);
  BN_bn2binpad(d, host.private_key, 32);
  BN_free(d);
  EVP_PKEY_free(k);
  host.has_key = true;
  host.key_flags = cfg->flags;
  return ESP_OK;
}
static EC_KEY *load_key(void) {
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
  EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
  BIGNUM *d = BN_bin2bn(host.private_key, 32, NULL);
  EC_POINT *p = EC_POINT_new(EC_KEY_get0_group(k));
  EC_POINT_mul(EC_KEY_get0_group(k), p, d, NULL, NULL, NULL);
  EC_KEY_set_private_key(k, d);
  EC_KEY_set_public_key(k, p);
  EC_POINT_free(p);
  BN_free(d);
  return k;
}
esp_err_t esp_tee_sec_storage_ecdsa_get_pubkey(const esp_tee_sec_storage_key_cfg_t *cfg, esp_tee_sec_storage_ecdsa_pubkey_t *out) {
  (void) cfg;
  if (!host.has_key) return ESP_ERR_NOT_FOUND;
  EC_KEY *k = load_key();
  uint8_t point[65];
  EC_POINT_point2oct(EC_KEY_get0_group(k), EC_KEY_get0_public_key(k), POINT_CONVERSION_UNCOMPRESSED, point, 65, NULL);
  memcpy(out->pub_x, point + 1, 32);
  memcpy(out->pub_y, point + 33, 32);
  EC_KEY_free(k);
  return ESP_OK;
}
esp_err_t esp_tee_sec_storage_ecdsa_sign(const esp_tee_sec_storage_key_cfg_t *cfg, const uint8_t *hash, size_t len,
                                         esp_tee_sec_storage_ecdsa_sign_t *out) {
  (void) cfg;
  if (!host.has_key) return ESP_ERR_NOT_FOUND;
  host.signatures++;
  EC_KEY *k = load_key();
  ECDSA_SIG *sig = ECDSA_do_sign(hash, (int) len, k);
  BN_bn2binpad(ECDSA_SIG_get0_r(sig), out->signature, 32);
  BN_bn2binpad(ECDSA_SIG_get0_s(sig), out->signature + 32, 32);
  ECDSA_SIG_free(sig);
  EC_KEY_free(k);
#pragma GCC diagnostic pop
  return ESP_OK;
}

esp_err_t nvs_open_from_partition(const char *part, const char *ns, int mode, nvs_handle_t *out) {
  (void) mode;
  *out = 1;
  // The namespace of the keys is off limits.
  return strcmp(part, "secure_storage") == 0 && strcmp(ns, "tee_sec_stg_ns") != 0 && strlen(ns) <= 15 ? ESP_OK : ESP_FAIL;
}
esp_err_t nvs_get_blob(nvs_handle_t h, const char *key, void *out, size_t *len) {
  (void) h, (void) key;
  if (!host.has_ueid) return ESP_ERR_NVS_NOT_FOUND;
  memcpy(out, host.ueid, *len = 33);
  return ESP_OK;
}
esp_err_t nvs_set_blob(nvs_handle_t h, const char *key, const void *data, size_t len) {
  (void) h, (void) key;
  if (len != 33) return ESP_FAIL;
  memcpy(host.ueid, data, 33);
  host.has_ueid = true;
  return ESP_OK;
}
esp_err_t nvs_commit(nvs_handle_t h) { (void) h; return ESP_OK; }
void nvs_close(nvs_handle_t h) { (void) h; }

// Flash: app at 0x10000, TEE in slot tee_1 at 0x400000
#define APP 0x10000u
#define TEE 0x400000u
static esp_partition_info_t app = {ESP_PARTITION_MAGIC, 0, 0x10, {APP, 0x170000}, "app0", 0};
esp_partition_info_t *esp_tee_flash_get_running_ree_partition(void) { return &app; }
esp_err_t esp_tee_flash_find_partition(uint8_t type, uint8_t subtype, const char *label, esp_partition_info_t *out) {
  (void) label;
  esp_partition_info_t p = {ESP_PARTITION_MAGIC, type, subtype, {TEE - 0x40000 + (subtype & 1) * 0x40000, 0x40000}, "tee_0", 0};
  p.label[4] += subtype & 1;
  *out = p;
  return ESP_OK;
}
bool esp_tee_flash_check_paddr_in_active_tee_part(size_t paddr) { return paddr >= TEE && paddr < TEE + 0x40000; }
static const image_t *image_at(uint32_t addr, uint32_t *offset) {
  *offset = addr - (addr >= TEE ? TEE : APP);
  return addr >= TEE ? &host.tee : &host.app;
}
esp_err_t esp_image_get_metadata(const esp_partition_pos_t *pos, esp_image_metadata_t *meta) {
  uint32_t offset;
  meta->image_len = image_at(pos->offset, &offset)->image_len;
  return meta->image_len ? ESP_OK : ESP_FAIL;
}
const void *esp_tee_flash_mmap(uint32_t addr, uint32_t size) {
  uint32_t offset;
  const image_t *i = image_at(addr, &offset);
  if (host.mapped || offset + size > i->size) return NULL;
  host.mapped = true;
  host.steps++;
  return i->data + offset;
}
void esp_tee_flash_munmap(const void *p) { (void) p; host.mapped = false; }

const esp_app_desc_t *esp_app_get_description(void) {
  static const esp_app_desc_t desc = {{0xAB, 0xCD}};
  return &desc;
}
