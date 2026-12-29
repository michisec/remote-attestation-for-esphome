// Preparation of the runtime checks in the REE. Only the TEE uses this data.
#include "esphome/core/defines.h"

#ifdef USE_ATTESTATION_RUNTIME

#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

#include "att_policy.h"

static_assert(ATTESTATION_POLICY_SIZE >= sizeof(att_policy_t) && ATTESTATION_POLICY_SIZE <= ATT_POLICY_MAX_SIZE);

extern "C" {

// Placeholder right behind esp_app_desc_t. build_policy.py fills it after linking.
extern const uint8_t att_policy[ATTESTATION_POLICY_SIZE];
__attribute__((used, section(".rodata_custom_desc"), aligned(4)))
const uint8_t att_policy[ATTESTATION_POLICY_SIZE] = {1};  // not 0, so that it ends up in the image

StackType_t *__real_pxPortInitialiseStack(StackType_t *top, TaskFunction_t code, void *params);

/// FreeRTOS does not remember which function a task was started with. So we store it at the upper
/// end of its stack, and the actual stack starts 16 bytes below. check_tasks.c reads it there.
StackType_t *__wrap_pxPortInitialiseStack(StackType_t *top, TaskFunction_t code, void *params) {
  auto *entry = reinterpret_cast<uint32_t *>(reinterpret_cast<uintptr_t>(top) - 16);
  entry[0] = reinterpret_cast<uint32_t>(code);
  entry[1] = ~entry[0];
  return __real_pxPortInitialiseStack(reinterpret_cast<StackType_t *>(entry), code, params);
}

}  // extern "C"

#endif  // USE_ATTESTATION_RUNTIME
