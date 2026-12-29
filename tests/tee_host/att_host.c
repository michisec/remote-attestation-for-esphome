// The real TEE code as a PC program.
//   att_host <state> <app.bin> <app length> <tee.bin> <tee length> <command>...
// Commands, in order: fuse=<no>:<bits>  mac=<hex>  identity  token:<nonce>  finding
//   sram=<file>  poke=<address>:<value>  mmu=<entry>:<value>  pmp=<no>:<value>  vector=<address>  interrupts=<address>  lpx
//   boot (the REE runs from here on)  run=<ms> (timer only)  app=<file> (change the flash)
// The state (key) is kept in a file. Every call is a new boot.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "att_device.h"
#include "att_hw.h"
#include "att_policy.h"
#include "att_runtime.h"
#include "host.h"

static image_t load(const char *path, const char *len) {
  image_t i = {0};
  FILE *f = fopen(path, "rb");
  if (!f) exit(2);
  fseek(f, 0, SEEK_END);
  i.size = (uint32_t) ftell(f);
  rewind(f);
  i.data = malloc(i.size);
  if (fread(i.data, 1, i.size, f) != i.size) exit(2);
  fclose(f);
  i.image_len = (uint32_t) strtoul(len, NULL, 0);
  return i;
}

int main(int argc, char **argv) {
  if (argc < 7) return 2;
  FILE *f = fopen(argv[1], "rb");
  if (f) {
    if (fread(&host, sizeof(host), 1, f) != 1) return 2;
    fclose(f);
  }
  host.mapped = false;
  host.app = load(argv[2], argv[3]);
  host.tee = load(argv[4], argv[5]);

  att_device_boot();
  uint8_t *nonce = ree_memory, *out = ree_memory + 64;
  size_t *len = (size_t *) (ree_memory + 2048);
  uint64_t now = 0;
  uint32_t delay = 0;
  (void) delay;
  for (int a = 6; a < argc; a++) {
    int fuse, bits;
    unsigned at, value;
#ifdef TEST_RUNTIME
    if (strncmp(argv[a], "sram=", 5) == 0) {
      f = fopen(argv[a] + 5, "rb");
      if (!f || fread(sram, 1, SRAM_SIZE, f) != SRAM_SIZE) return 2;
      fclose(f);
      continue;
    }
    if (sscanf(argv[a], "poke=%x:%x", &at, &value) == 2) {
      memcpy(sram + (at - SRAM_START), &value, 4);
      continue;
    }
    if (sscanf(argv[a], "mmu=%u:%x", &at, &value) == 2) {
      mmu[at] = value;
      continue;
    }
    if (sscanf(argv[a], "pmp=%u:%x", &at, &value) == 2) {
      pmp[at] = value;
      continue;
    }
    if (sscanf(argv[a], "vector=%x", &vector_table) == 1) continue;
    if (sscanf(argv[a], "interrupts=%x", &interrupt_table) == 1) continue;
    if (strcmp(argv[a], "lpx") == 0) {
      lp_ram_executable = true;
      continue;
    }
    if (strncmp(argv[a], "app=", 4) == 0) {
      free(host.app.data);
      host.app = load(argv[a] + 4, argv[3]);
      continue;
    }
    if (strcmp(argv[a], "boot") == 0) {  // like __wrap_esp_tee_flash_set_running_ree_partition
      att_check_mmu_snapshot();
      att_runtime_set_policy(host.app.data + ATT_POLICY_FLASH_OFFSET, ATT_POLICY_MAX_SIZE);
      uint8_t secret[32];
      psa_generate_random(secret, 32);
      att_runtime_seed(secret);
      att_runtime_reset_clock();
      continue;
    }
    if (sscanf(argv[a], "run=%u", &value) == 1) {
      for (const uint64_t until = now + value; now < until; now += delay) delay = att_runtime_tick(now);
      continue;
    }
    if (strcmp(argv[a], "finding") == 0) {
      att_finding_t *finding = (att_finding_t *) out;
      if (_ss_att_get_finding(out, sizeof(*finding)) != ESP_OK) return 1;
      printf("%08x%08x%08x\n", finding->check, finding->address, finding->found);
      continue;
    }
#endif
    (void) at, (void) value, (void) now;
    if (sscanf(argv[a], "fuse=%d:%d", &fuse, &bits) == 2) {
      fuses[fuse] = (size_t) bits;
      continue;
    }
    if (strncmp(argv[a], "mac=", 4) == 0) {
      if (strlen(argv[a]) != 16) return 2;
      for (int i = 0; i < 6; i++) sscanf(argv[a] + 4 + 2 * i, "%2hhx", &factory_mac[i]);
      continue;
    }
    const bool identity = strcmp(argv[a], "identity") == 0;
    esp_err_t err;
    if (identity) {
      err = _ss_att_start(NULL, 0);
    } else {
      if (strncmp(argv[a], "token:", 6) != 0 || strlen(argv[a]) != 70) return 2;
      for (int i = 0; i < 32; i++) sscanf(argv[a] + 6 + 2 * i, "%2hhx", &nonce[i]);
      err = _ss_att_start(nonce, 32);
    }
    while (err == ESP_OK && (err = _ss_att_step()) == 1) err = ESP_OK;
    if (err == ESP_OK) err = identity ? _ss_att_get_identity(out, 1280, len) : _ss_att_finish(out, 1280, len);
    if (err != ESP_OK) {
      fprintf(stderr, "Error 0x%x\n", err);
      return 1;
    }
    for (size_t i = 0; i < *len; i++) printf("%02x", out[i]);
    putchar('\n');
  }
  free(host.app.data);
  free(host.tee.data);
  host.app.data = host.tee.data = NULL;
  f = fopen(argv[1], "wb");
  return f && fwrite(&host, sizeof(host), 1, f) == 1 && fclose(f) == 0 ? 0 : 2;
}
