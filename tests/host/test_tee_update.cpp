// Tests apply_tee_update() against real build results.
// Usage: test <ota.bin> <app length> <TEE image> <slot size> <esp_tee.ota.bin> <TEE length>
#include <cstdarg>
#include <cstring>
#include <fstream>
#include <iterator>
#include <vector>

#include "att_abi.h"
#include "tee_update.h"

using Bytes = std::vector<uint8_t>;
static Bytes flash, tee_slot;
static uint32_t app_len;
static uint8_t running_sha[32];
static bool begun, ended;
static int fail_write_at;

esp_err_t esp_partition_read(const esp_partition_t *p, size_t off, void *dst, size_t len) {
  if (off + len > p->size) return ESP_FAIL;
  memcpy(dst, flash.data() + off, len);
  return ESP_OK;
}
esp_err_t esp_image_get_metadata(const esp_partition_pos_t *, esp_image_metadata_t *m) {
  m->image_len = app_len;
  return ESP_OK;
}
uint32_t esp_tee_service_call(int, ...) {
  va_list ap;
  va_start(ap, 0);
  va_arg(ap, int);
  auto *info = va_arg(ap, att_tee_info_t *);
  va_end(ap);
  info->abi = ATT_ABI;
  memcpy(info->elf_sha256, running_sha, 32);
  return ESP_OK;
}
uint32_t esp_tee_service_call_with_noniram_intr_disabled(int argc, ...) {
  va_list ap;
  va_start(ap, argc);
  int id = va_arg(ap, int);
  uint32_t ret = ESP_OK;
  if (id == SS_ESP_TEE_OTA_BEGIN) {
    begun = true;
  } else if (id == SS_ESP_TEE_OTA_WRITE) {
    uint32_t pos = va_arg(ap, uint32_t);
    auto *data = va_arg(ap, const uint8_t *);
    uint32_t len = va_arg(ap, uint32_t);
    if (fail_write_at >= 0 && pos >= (uint32_t) fail_write_at) ret = (uint32_t) ESP_FAIL;
    if (pos != tee_slot.size() || len % 4 != 0) ret = (uint32_t) ESP_FAIL;  // without gaps and aligned
    if (ret == ESP_OK) tee_slot.insert(tee_slot.end(), data, data + len);
  } else {
    ended = true;
  }
  va_end(ap);
  return ret;
}

static Bytes load(const char *path) {
  std::ifstream f(path, std::ios::binary);
  return Bytes(std::istreambuf_iterator<char>(f), {});
}
#define CHECK(c) \
  if (!(c)) { printf("ERROR line %d: %s\n", __LINE__, #c); return 1; }

using esphome::attestation::UpdateKind;
static UpdateKind kind;

int main(int argc, char **argv) {
  if (argc != 7) return 2;
  const Bytes ota = load(argv[1]), tee = load(argv[3]), tee_ota = load(argv[5]);
  const uint32_t len_app = strtoul(argv[2], nullptr, 0), len_tee = strtoul(argv[6], nullptr, 0);
  const esp_partition_t part{0x10000, (uint32_t) strtoul(argv[4], nullptr, 0)};
  auto run = [&](const Bytes &image, uint32_t len) {
    app_len = len;
    flash = image;
    flash.resize(part.size, 0xFF);
    tee_slot.clear();
    begun = ended = false;
    return esphome::attestation::apply_tee_update(&part, kind);
  };
  const size_t tee_off = ota.size() - tee.size();
  auto change = [](Bytes b, size_t end, auto f) {
    f(*(reinterpret_cast<att_bundle_header_t *>(b.data() + end) - 1));
    return b;
  };
  auto with = [&](auto f) { return change(ota, tee_off, f); };
  fail_write_at = -1;

  // app with TEE
  CHECK(run(ota, len_app) == ESP_OK && begun && ended && tee_slot == tee && kind == UpdateKind::APP);
  // If this TEE is already running, nothing is written.
  memcpy(running_sha, tee.data() + 32 + 144, 32);
  CHECK(run(ota, len_app) == ESP_OK && !begun && kind == UpdateKind::APP);

  // app without TEE: only allowed if the required TEE is running
  Bytes bare = with([](auto &h) { h.tee_offset = h.tee_size = 0; });
  bare.resize(tee_off);
  CHECK(run(bare, len_app) == ESP_OK && !begun && kind == UpdateKind::APP);
  memset(running_sha, 0, 32);
  CHECK(run(bare, len_app) == ESP_ERR_INVALID_STATE && !begun);

  // separate TEE file
  CHECK(run(tee_ota, len_tee) == ESP_OK && begun && ended && tee_slot == tee && kind == UpdateKind::TEE);
  CHECK(run(change(tee_ota, tee_ota.size(), [](auto &h) { h.abi++; }), len_tee) == ESP_ERR_INVALID_VERSION);
  CHECK(!begun && kind == UpdateKind::TEE);  // never start it as an app, even then

  // firmware without trailer
  CHECK(run(Bytes(ota.begin(), ota.begin() + len_app), len_app) == ESP_ERR_NOT_FOUND && !begun);
  // different layout, different ABI, impossible sizes and offsets
  CHECK(run(with([](auto &h) { h.dram_size += 0x100; }), len_app) == ESP_ERR_INVALID_VERSION && !begun);
  CHECK(run(with([](auto &h) { h.abi++; }), len_app) == ESP_ERR_INVALID_VERSION && !begun);
  CHECK(run(with([](auto &h) { h.tee_size = 0xFFFFFFFF; }), len_app) == ESP_ERR_NOT_FOUND && !begun);
  CHECK(run(with([](auto &h) { h.tee_offset += 0x10000; }), len_app) == ESP_ERR_NOT_FOUND && !begun);
  CHECK(run(with([](auto &h) { h.tee_offset = 0xFFFFFFFF; }), len_app) == ESP_ERR_NOT_FOUND && !begun);

  // write error: do not switch over
  fail_write_at = 4096;
  CHECK(run(ota, len_app) != ESP_OK && !ended);
  puts("ok");
  return 0;
}
