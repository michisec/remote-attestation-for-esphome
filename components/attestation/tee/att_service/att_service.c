// Secure services for attestation. Sequence as seen by the REE:
//   att_start(nonce) -> att_step() until ATT_STEP_DONE -> att_finish(token)
// Without a nonce the same sequence only creates key and UEID, after that att_get_identity() works.
//
// All pointers and lengths come from the REE and are checked. Inputs are copied into the TEE first,
// because the REE can change its memory during a call.
#include <stdlib.h>
#include <string.h>

#include "att_abi.h"
#include "att_cbor.h"
#include "att_config.h"
#include "att_device.h"
#include "att_hw.h"
#include "att_modules.h"
#include "att_runtime.h"
#include "att_token.h"
#include "esp_app_desc.h"
#include "esp_err.h"
#include "esp_fault.h"
#include "esp_tee.h"
#include "esp_tee_memory_utils.h"
#include "multi_heap.h"

static const att_collector_t *const COLLECTORS[] = {ATT_COLLECTORS};
#define COLLECTOR_COUNT (sizeof(COLLECTORS) / sizeof(COLLECTORS[0]))

typedef enum { IDLE, SEED, PROVISION, COLLECT, RUNTIME, READY } state_t;

static struct {
  state_t state;
  bool with_token;
  bool provisioned;
  bool booted;
  size_t collector;
  bool collecting;
  att_evidence_t evidence;
} s;

static bool ree_buffer_ok(const void *p, size_t len, size_t align) {
  return ((uintptr_t) p % align) == 0 && esp_tee_buf_in_ree(p, len);
}

// -1 means "TEE busy" to the REE, so none of our errors may look like that.
static esp_err_t to_ree(esp_err_t err) { return err == ESP_FAIL ? ESP_ERR_INVALID_RESPONSE : err; }

extern uint32_t _tee_stack_bottom[], _tee_stack[], _tee_intr_stack_bottom[], _tee_intr_stack[];

// The clock of the runtime checks starts here and not at boot, because the REE resets the timer group
// at startup. If the REE stops it later, it continues with the next request, and the
// verifier notices the missing runs.
static void start_clock(void) {
#if ATT_RUNTIME
  const uint32_t ree = att_hw_stop_ree();
  static bool cleaned;
  if (!cleaned) {
    // esp_tee_init() switches the stack in the middle of the function and then writes its local variables
    // to the start of the interrupt stack. That would distort the measurement in unused_bytes().
    memset(_tee_intr_stack_bottom, 0, 128);
    cleaned = true;
  }
  att_hw_start_timer();
  att_hw_resume_ree(ree);
#endif
}

// Replacement for removed services, see CMakeLists.txt.
int att_service_removed(void) { return ESP_ERR_NOT_SUPPORTED; }

uint32_t _ss_att_get_abi(void) {
  start_clock();
  return ATT_ABI;
}

// esp_tee_init() fills both stacks with zeros. Whatever is still 0 at the bottom was never used.
static uint32_t unused_bytes(const uint32_t *bottom, const uint32_t *top) {
  const uint32_t *p = bottom;
  while (p < top && *p == 0) {
    p++;
  }
  return (uint32_t) ((uintptr_t) p - (uintptr_t) bottom);
}

esp_err_t _ss_att_get_tee_info(att_tee_info_t *out, size_t out_size) {
  bool valid = out_size == sizeof(att_tee_info_t) && ree_buffer_ok(out, sizeof(*out), _Alignof(att_tee_info_t));
  if (!valid) {
    return ESP_ERR_INVALID_ARG;
  }
  ESP_FAULT_ASSERT(valid);

  att_tee_info_t info = {
      .abi = ATT_ABI,
      .heap_free = esp_tee_heap_get_free_size(),
      .heap_min_free = esp_tee_heap_get_min_free_size(),
      .stack_min_free = unused_bytes(_tee_stack_bottom, _tee_stack),
      .intr_stack_min_free = unused_bytes(_tee_intr_stack_bottom, _tee_intr_stack),
  };
  memcpy(info.elf_sha256, esp_app_get_description()->app_elf_sha256, sizeof(info.elf_sha256));
  *out = info;
  return ESP_OK;
}

esp_err_t _ss_att_start(const uint8_t *nonce, size_t nonce_len) {
  start_clock();
  s.state = IDLE;
  s.with_token = nonce != NULL || nonce_len != 0;
  if (s.with_token) {
    bool valid = nonce_len == ATT_NONCE_SIZE && ree_buffer_ok(nonce, ATT_NONCE_SIZE, 1);
    if (!valid) {
      return ESP_ERR_INVALID_ARG;
    }
    ESP_FAULT_ASSERT(valid);
    memcpy(s.evidence.nonce, nonce, ATT_NONCE_SIZE);
  }
  s.collector = 0;
  s.collecting = false;
  s.state = SEED;
  return ESP_OK;
}

static esp_err_t provision(void) {
  esp_err_t err = att_provision(s.evidence.ueid);
  if (err == ESP_OK && !s.booted) {
    err = psa_generate_random(s.evidence.bootseed, sizeof(s.evidence.bootseed)) == PSA_SUCCESS ? ESP_OK : ESP_FAIL;
    s.booted = err == ESP_OK;
    // From here on there is good entropy, see att_seed_step().
    uint8_t secret[ATT_HASH_SIZE];
    if (s.booted && psa_generate_random(secret, sizeof(secret)) == PSA_SUCCESS) {
      att_runtime_seed(secret);
    }
  }
  s.provisioned = err == ESP_OK;
  return err;
}

static esp_err_t collect(bool *done) {
  const att_collector_t *c = COLLECTORS[s.collector];
  if (!s.collecting) {
    s.collecting = true;
    return c->start();
  }
  bool collector_done = false;
  esp_err_t err = c->step(&s.evidence.measurements, &collector_done);
  if (err == ESP_OK && collector_done) {
    s.collecting = false;
    *done = ++s.collector == COLLECTOR_COUNT;
  }
  return err;
}

static bool runtime_step(void) {
#if ATT_RUNTIME
  const uint32_t ree = att_hw_stop_ree();
  const bool done = att_runtime_step();
  att_hw_resume_ree(ree);
  return done;
#else
  return att_runtime_step();
#endif
}

int _ss_att_step(void) {
  esp_err_t err = ESP_ERR_INVALID_STATE;
  bool done = false;
  switch (s.state) {
    case SEED:
      err = att_seed_step(&done);
      if (done) {
        s.state = PROVISION;
      }
      break;
    case PROVISION:
      err = provision();
      s.state = s.with_token ? COLLECT : READY;
      break;
    case COLLECT:
      err = collect(&done);
      if (done) {
        att_runtime_begin();
        s.state = RUNTIME;
      }
      break;
    case RUNTIME:
      if (runtime_step()) {
        s.state = READY;
      }
      err = ESP_OK;
      break;
    default:
      break;
  }
  if (err != ESP_OK) {
    s.state = IDLE;
    return to_ree(err);
  }
  return s.state == READY ? ATT_STEP_DONE : ATT_STEP_MORE;
}

esp_err_t _ss_att_finish(uint8_t *out, size_t cap, size_t *out_len) {
  bool valid = ree_buffer_ok(out, cap, 1) && ree_buffer_ok(out_len, sizeof(*out_len), _Alignof(size_t));
  if (!valid) {
    return ESP_ERR_INVALID_ARG;
  }
  ESP_FAULT_ASSERT(valid);
  if (s.state != READY || !s.with_token) {
    return ESP_ERR_INVALID_STATE;
  }
  s.state = IDLE;  // each measurement yields at most one token

  // Do not write directly to the REE: it could change the content between hash and signature.
  uint8_t *token = malloc(ATT_TOKEN_BUFFER_SIZE);
  if (token == NULL) {
    return ESP_ERR_NO_MEM;
  }
  size_t len = 0;
  att_read_hardening(&s.evidence);
  esp_err_t err = att_token_build(&s.evidence, token, ATT_TOKEN_BUFFER_SIZE, &len);
  if (err == ESP_OK && len > cap) {
    err = ESP_ERR_INVALID_SIZE;
  }
  if (err == ESP_OK) {
    memcpy(out, token, len);
    *out_len = len;
  }
  free(token);
  return to_ree(err);
}

// Public data for registration: [profile, COSE_Key, ueid, oemid]
esp_err_t _ss_att_get_identity(uint8_t *out, size_t cap, size_t *out_len) {
  bool valid = ree_buffer_ok(out, cap, 1) && ree_buffer_ok(out_len, sizeof(*out_len), _Alignof(size_t));
  if (!valid) {
    return ESP_ERR_INVALID_ARG;
  }
  ESP_FAULT_ASSERT(valid);
  if (!s.provisioned) {
    return ESP_ERR_INVALID_STATE;
  }
  static const uint8_t oemid[ATT_OEMID_SIZE] = ATT_OEMID;
  uint8_t key[80], buf[256];
  size_t key_len = 0;
  esp_err_t err = att_signer.cose_key(key, sizeof(key), &key_len);
  if (err != ESP_OK) {
    return to_ree(err);
  }
  att_cbor_t w = {.buf = buf, .cap = sizeof(buf)};
  att_cbor_array(&w, 4);
  att_cbor_text(&w, att_signer.profile_uri);
  att_cbor_raw(&w, key, key_len);
  att_cbor_bytes(&w, s.evidence.ueid, ATT_UEID_SIZE);
  att_cbor_bytes(&w, oemid, sizeof(oemid));
  if (w.overflow || w.len > cap) {
    return ESP_ERR_INVALID_SIZE;
  }
  memcpy(out, buf, w.len);
  *out_len = w.len;
  return ESP_OK;
}

// Only for debugging in the device log: the last deviation. Does not count as evidence.
esp_err_t _ss_att_get_finding(att_finding_t *out, size_t out_size) {
  bool valid = out_size == sizeof(*out) && ree_buffer_ok(out, sizeof(*out), _Alignof(att_finding_t));
  if (!valid) {
    return ESP_ERR_INVALID_ARG;
  }
  ESP_FAULT_ASSERT(valid);
  *out = att_last_finding;
  return ESP_OK;
}
