// Invalid pointers, lengths, states and a key planted by the REE.
#include <stdio.h>
#include <string.h>

#include "att_abi.h"
#include "att_cbor.h"
#include "att_device.h"
#include "host.h"

#define CHECK(c) do { if (!(c)) { printf("ERROR line %d: %s\n", __LINE__, #c); return 1; } } while (0)

static uint8_t image[20000];
static uint8_t tee_memory[4096] __attribute__((aligned(16)));

static int run_steps(void) {
  int r;
  while ((r = _ss_att_step()) == ATT_STEP_MORE) {}
  return r;
}

int main(void) {
  uint8_t *ree = ree_memory, *end = ree_memory + sizeof(ree_memory);
  size_t *len = (size_t *) (ree + 2048);
  host.app = host.tee = (image_t) {image, sizeof(image), sizeof(image)};

  CHECK(_ss_att_get_abi() == ATT_ABI);

  // att_get_tee_info
  CHECK(_ss_att_get_tee_info(ree, sizeof(att_tee_info_t)) == ESP_OK);
  CHECK(((att_tee_info_t *) ree)->elf_sha256[0] == 0xAB);
  CHECK(_ss_att_get_tee_info(NULL, sizeof(att_tee_info_t)) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_get_tee_info(tee_memory, sizeof(att_tee_info_t)) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_get_tee_info(ree + 1, sizeof(att_tee_info_t)) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_get_tee_info(end - 4, sizeof(att_tee_info_t)) == ESP_ERR_INVALID_ARG);
  for (size_t n = 0; n < 64; n++)
    if (n != sizeof(att_tee_info_t)) CHECK(_ss_att_get_tee_info(ree, n) == ESP_ERR_INVALID_ARG);

  // wrong order
  CHECK(_ss_att_step() == ESP_ERR_INVALID_STATE);
  CHECK(_ss_att_finish(ree, 1280, len) == ESP_ERR_INVALID_STATE);
  CHECK(_ss_att_get_identity(ree, 512, len) == ESP_ERR_INVALID_STATE);

  // att_start: pointers and lengths, also with overflow
  CHECK(_ss_att_start(tee_memory, 32) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_start(NULL, 32) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_start(ree, 0) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_start(ree, 31) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_start(ree, 33) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_start(ree, SIZE_MAX) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_start(end - 31, 32) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_start(ree - 1, 32) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_start((void *) (UINTPTR_MAX - 8), 32) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_step() == ESP_ERR_INVALID_STATE);  // a rejected start does not start anything

  // An internal error must not look like "busy" (-1) and aborts the sequence
  host.random_fails = true;
  CHECK(_ss_att_start(ree, 32) == ESP_OK && _ss_att_step() == ESP_ERR_INVALID_RESPONSE);
  CHECK(_ss_att_step() == ESP_ERR_INVALID_STATE);
  host.random_fails = false;

  // Without a boot seed there is no token, also if only the random numbers failed at boot
  CHECK(_ss_att_start(ree, 32) == ESP_OK && run_steps() == ESP_ERR_INVALID_STATE);
  host.random_fails = true;
  att_device_boot();
  host.random_fails = false;
  CHECK(_ss_att_start(ree, 32) == ESP_OK && run_steps() == ESP_ERR_INVALID_STATE);
  CHECK(_ss_att_get_identity(ree, 512, len) == ESP_ERR_INVALID_STATE && !host.has_key);
  att_device_boot();

  // A planted key without the TEE-only flag is replaced, not used
  host.has_key = true;
  host.key_flags = 0;
  memset(host.private_key, 1, 32);
  CHECK(_ss_att_start(ree, 32) == ESP_OK);
  CHECK(_ss_att_step() == ATT_STEP_MORE);
  CHECK(_ss_att_finish(ree, 1280, len) == ESP_ERR_INVALID_STATE);  // measurement not finished yet
  CHECK(run_steps() == ATT_STEP_DONE);
  CHECK(host.key_flags & SEC_STORAGE_FLAG_TEE_ONLY);
  CHECK(host.private_key[0] != 1 || host.private_key[1] != 1);
  CHECK(host.random_calls > 1024);  // reseed before key generation
  CHECK(!host.mapped);

  // att_finish: bad buffers do not use up the measurement and sign nothing
  CHECK(_ss_att_finish(tee_memory, 1280, len) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_finish(ree, 1280, (size_t *) tee_memory) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_finish(ree, 1280, (size_t *) (ree + 1)) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_finish(ree, SIZE_MAX, len) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_finish(end - 100, 101, len) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_finish(ree, 0, len) == ESP_ERR_INVALID_ARG);
  CHECK(host.signatures == 0);
  CHECK(_ss_att_finish(ree, 1280, len) == ESP_OK && *len > 500 && *len < 1280);
  const size_t token_len = *len;
  CHECK(_ss_att_finish(ree, 1280, len) == ESP_ERR_INVALID_STATE);  // only one token per measurement
  CHECK(host.signatures == 1);

  // buffer too small: write nothing
  CHECK(_ss_att_start(ree, 32) == ESP_OK && run_steps() == ATT_STEP_DONE);
  memset(ree, 0xEE, 2048);
  CHECK(_ss_att_finish(ree, token_len - 1, len) == ESP_ERR_INVALID_SIZE);
  for (size_t i = 0; i < 2048; i++) CHECK(ree[i] == 0xEE);
  // exactly fitting buffer at the end of REE memory
  CHECK(_ss_att_start(ree, 32) == ESP_OK && run_steps() == ATT_STEP_DONE);
  CHECK(_ss_att_finish(end - token_len, token_len, len) == ESP_OK && *len == token_len);

  // identity
  CHECK(_ss_att_get_identity(tee_memory, 512, len) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_get_identity(ree, 10, len) == ESP_ERR_INVALID_SIZE);
  CHECK(_ss_att_get_identity(ree, 512, len) == ESP_OK && *len < ATT_MAX_IDENTITY_SIZE);
  CHECK(_ss_att_start(NULL, 0) == ESP_OK && run_steps() == ATT_STEP_DONE);
  CHECK(_ss_att_finish(ree, 1280, len) == ESP_ERR_INVALID_STATE);  // no token without a nonce

  // If the key loses the flag, nothing is signed any more
  CHECK(_ss_att_start(ree, 32) == ESP_OK && run_steps() == ATT_STEP_DONE);
  host.key_flags = 0;
  const int before = host.signatures;
  CHECK(_ss_att_finish(ree, 1280, len) != ESP_OK && host.signatures == before);

  // image longer than the partition
  host.app.image_len = 0x170001;
  CHECK(_ss_att_start(ree, 32) == ESP_OK && run_steps() == ESP_ERR_INVALID_SIZE);
  CHECK(_ss_att_finish(ree, 1280, len) == ESP_ERR_INVALID_STATE);

  // last deviation, only for the log
  CHECK(_ss_att_get_finding(ree, sizeof(att_finding_t)) == ESP_OK && ((att_finding_t *) ree)->check == ATT_NO_FINDING);
  CHECK(_ss_att_get_finding(tee_memory, sizeof(att_finding_t)) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_get_finding(NULL, sizeof(att_finding_t)) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_get_finding(ree + 2, sizeof(att_finding_t)) == ESP_ERR_INVALID_ARG);
  CHECK(_ss_att_get_finding(ree, sizeof(att_finding_t) - 1) == ESP_ERR_INVALID_ARG);

  // CBOR writer: limits of Preferred Serialization and overflow
  const struct { int32_t v; size_t n; } ints[] = {{0, 1}, {23, 1}, {24, 2}, {255, 2}, {256, 3}, {65535, 3}, {65536, 5}, {-1, 1},
                                                  {-24, 1}, {-25, 2}, {-256, 2}, {-257, 3}, {-65537, 5}, {INT32_MIN, 5}};
  for (size_t i = 0; i < sizeof(ints) / sizeof(ints[0]); i++) {
    uint8_t b[8];
    att_cbor_t w = {.buf = b, .cap = sizeof(b)};
    att_cbor_int(&w, ints[i].v);
    CHECK(w.len == ints[i].n && !w.overflow);
  }
  uint8_t small[4];
  att_cbor_t w = {.buf = small, .cap = sizeof(small)};
  att_cbor_bytes(&w, image, 4);
  CHECK(w.overflow && w.len <= sizeof(small));
  puts("ok");
  return 0;
}
