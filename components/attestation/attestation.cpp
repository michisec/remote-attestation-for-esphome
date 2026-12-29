#include "attestation.h"

#include <esp_err.h>
#include <esp_timer.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

#include "esp_tee.h"
#include "secure_service_num.h"
#ifdef USE_OPENTHREAD_SRP
#include <algorithm>
#include <cstring>

#include <openthread/srp_client.h>
#include <openthread/thread.h>

#include "esphome/components/openthread/openthread.h"
#elif defined(USE_MDNS)
#include <mdns.h>
#endif

#include "esphome/core/alloc_helpers.h"
#include "esphome/core/application.h"
#include "esphome/core/hal.h"
#include "esphome/core/helpers.h"
#include "esphome/core/log.h"

#ifdef USE_OTA_STATE_LISTENER
#include <esp_ota_ops.h>

#include "esphome/components/watchdog/watchdog.h"
#include "tee_update.h"
#endif

namespace esphome::attestation {

static const char *const TAG = "attestation";
static const char *const EVENT_TOKEN = "esphome.attestation_token";
static const char *const EVENT_IDENTITY = "esphome.attestation_identity";
#ifdef USE_MDNS
static constexpr uint32_t ANNOUNCE_INTERVAL_ID = 0;
#endif

static constexpr uint32_t TASK_STACK = 3072;
static constexpr UBaseType_t TASK_PRIORITY = 1;  // like the main loop, not higher
static constexpr int BUSY_RETRIES = 100;

/// Calls a service. The variant used here suspends the scheduler, so only short steps.
/// -1 means that another task is in the TEE right now. Try again later.
template<typename... Args> static int call_tee(Request &request, Args... args) {
  for (int i = 0; i < BUSY_RETRIES; i++) {
    const int64_t start = esp_timer_get_time();
    const int ret = (int) esp_tee_service_call_with_noniram_intr_disabled(sizeof...(args), args...);
    const auto duration = (uint32_t) (esp_timer_get_time() - start);
    if (duration > request.longest_call_us) {
      request.longest_call_us = duration;
      request.longest_step = request.steps;
    }
    if (ret != -1)
      return ret;
    vTaskDelay(1);
  }
  return ESP_ERR_TIMEOUT;
}

static int run_request(Request &r) {
  int ret = r.identity ? call_tee(r, SS_ATT_START, nullptr, 0) : call_tee(r, SS_ATT_START, r.nonce, sizeof(r.nonce));
  if (ret != ESP_OK)
    return ret;
  do {
    vTaskDelay(1);  // let the main loop and Wi-Fi work
    r.steps++;
    ret = call_tee(r, SS_ATT_STEP);
  } while (ret == ATT_STEP_MORE);
  if (ret != ATT_STEP_DONE)
    return ret;
  const uint32_t steps = r.steps;
  r.steps = 0;
  ret = call_tee(r, r.identity ? SS_ATT_GET_IDENTITY : SS_ATT_FINISH, r.output, sizeof(r.output), &r.output_len);
  r.steps = steps;
  return ret;
}

static void request_task(void *arg) {
  auto &request = *static_cast<Request *>(arg);
  const int64_t start = esp_timer_get_time();
  request.error = run_request(request);
  request.duration_ms = (uint32_t) ((esp_timer_get_time() - start) / 1000);
  request.done.store(true, std::memory_order_release);
  App.wake_loop_threadsafe();
  vTaskDelete(nullptr);
}

void AttestationComponent::setup() {
  const uint32_t abi = esp_tee_service_call(1, SS_ATT_GET_ABI);
  if (abi != ATT_ABI) {
    ESP_LOGE(TAG, "TEE ABI 0x%08X does not match, expected 0x%08X", (unsigned) abi, (unsigned) ATT_ABI);
    this->mark_failed();
    return;
  }
  if (esp_tee_service_call(3, SS_ATT_GET_TEE_INFO, &this->tee_info_, sizeof(this->tee_info_)) != ESP_OK) {
    this->mark_failed();
    return;
  }
  this->register_service(&AttestationComponent::on_attest_, "attest", {"nonce"});
  this->register_service(&AttestationComponent::on_identity_, "attestation_identity");
#ifdef USE_OTA_STATE_LISTENER
  ota::get_global_ota_callback()->add_global_state_listener(this);
#endif
  this->announce_();
  this->disable_loop();
}

#ifdef USE_OPENTHREAD_SRP
/// Adds a TXT record to the service that ESPHome has registered with the Thread border router.
/// ESPHome has no hook for this, so the service is taken out, changed and added again.
static otError add_txt_record(otInstance *instance, const char *service_name, const char *key, const char *value) {
  for (const auto *it = otSrpClientGetServices(instance); it != nullptr; it = it->mNext) {
    if (strcmp(it->mName, service_name) != 0)
      continue;
    auto *service = const_cast<otSrpClientService *>(it);
    const uint8_t count = service->mNumTxtEntries;
    // OpenThread keeps using the records, so they are never freed.
    auto *records = new otDnsTxtEntry[count + 1];
    std::copy_n(service->mTxtEntries, count, records);
    records[count] = {key, reinterpret_cast<const uint8_t *>(value), static_cast<uint16_t>(strlen(value))};
    const otError err = otSrpClientClearService(instance, service);
    if (err != OT_ERROR_NONE) {
      delete[] records;
      return err;
    }
    service->mTxtEntries = records;
    service->mNumTxtEntries = count + 1;
    // OpenThread keeps a flag in mLease. Adding the service again would read it as a lease of weeks.
    service->mLease = 0;  // default, as ESPHome registers it
    return otSrpClientAddService(instance, service);
  }
  return OT_ERROR_NOT_FOUND;
}
#endif

void AttestationComponent::announce_() {
#ifdef USE_MDNS
  if (this->announcer_ == nullptr)
    return;
  // The services are registered after this component is set up. They cannot be changed before that.
  this->set_interval(ANNOUNCE_INTERVAL_ID, 1000, [this]() {
    if (!this->announcer_->is_failed()) {
      if (!this->announcer_->is_ready())
        return;
      // Only a hint for the discovery in Home Assistant, the verifier decides about trust.
#ifdef USE_OPENTHREAD_SRP
      auto lock = openthread::InstanceLock::try_acquire(10);
      if (!lock)
        return;  // OpenThread is busy, try again later
      const otError err = add_txt_record(lock.get_instance(), "_esphomelib._tcp", "attestation", "1");
      if (err != OT_ERROR_NONE)
        ESP_LOGW(TAG, "Not announced via Thread: %s", otThreadErrorToString(err));
#else
      const esp_err_t err = mdns_service_txt_item_set("_esphomelib", "_tcp", "attestation", "1");
      if (err != ESP_OK)
        ESP_LOGW(TAG, "Not announced via mDNS: %s", esp_err_to_name(err));
#endif
    }
    this->cancel_interval(ANNOUNCE_INTERVAL_ID);
  });
#endif
}

void AttestationComponent::dump_config() {
  char version[format_hex_size(8)];
  format_hex_to(version, this->tee_info_.elf_sha256, 8);
  ESP_LOGCONFIG(TAG,
                "Attestation:\n"
                "  TEE response: 0x%08X\n"
                "  TEE version: %s\n"
                "  TEE heap: %u bytes free",
                (unsigned) this->tee_info_.abi, version, (unsigned) this->tee_info_.heap_free);
}

void AttestationComponent::on_attest_(std::string nonce) {
  auto request = std::make_unique<Request>();
  if (nonce.size() != 2 * ATT_NONCE_SIZE || !parse_hex(nonce, request->nonce, ATT_NONCE_SIZE)) {
    this->fire_error_(EVENT_TOKEN, "invalid_nonce", nonce.substr(0, 2 * ATT_NONCE_SIZE));
    return;
  }
  if (this->request_) {
    this->fire_error_(EVENT_TOKEN, "busy", nonce);
    return;
  }
  this->start_(std::move(request));
}

void AttestationComponent::log_finding_() {
#ifdef USE_ATTESTATION_RUNTIME
  static const char *const NAMES[ATT_CHECK_COUNT] = ATT_CHECK_NAMES;
  att_finding_t finding;
  if (esp_tee_service_call(3, SS_ATT_GET_FINDING, &finding, sizeof(finding)) != ESP_OK || finding.check >= ATT_CHECK_COUNT)
    return;
  ESP_LOGW(TAG, "Last deviation in %s: address 0x%08X, found 0x%08X", NAMES[finding.check],
           (unsigned) finding.address, (unsigned) finding.found);
#endif
}

void AttestationComponent::on_identity_() {
  if (this->request_) {
    this->fire_error_(EVENT_IDENTITY, "busy", "");
    return;
  }
  auto request = std::make_unique<Request>();
  request->identity = true;
  this->start_(std::move(request));
}

void AttestationComponent::start_(std::unique_ptr<Request> request) {
  this->request_ = std::move(request);
  if (xTaskCreate(request_task, "attestation", TASK_STACK, this->request_.get(), TASK_PRIORITY, nullptr) != pdPASS) {
    this->request_->error = ESP_ERR_NO_MEM;
    this->request_->done = true;
  }
  this->enable_loop();
}

void AttestationComponent::loop() {
  if (!this->request_ || !this->request_->done.load(std::memory_order_acquire))
    return;
  this->disable_loop();
  const auto request = std::move(this->request_);
  const char *event = request->identity ? EVENT_IDENTITY : EVENT_TOKEN;
  const std::string nonce = request->identity ? "" : format_hex(request->nonce, ATT_NONCE_SIZE);
  ESP_LOGD(TAG, "%s after %u ms and %u steps, longest TEE call %u us in step %u (0: signature)",
           request->error == ESP_OK ? "Done" : "Failed", (unsigned) request->duration_ms, (unsigned) request->steps,
           (unsigned) request->longest_call_us, (unsigned) request->longest_step);
  if (esp_tee_service_call(3, SS_ATT_GET_TEE_INFO, &this->tee_info_, sizeof(this->tee_info_)) == ESP_OK) {
    const auto &t = this->tee_info_;
    ESP_LOGD(TAG, "TEE headroom since boot in bytes: heap %u, stack %u, interrupt stack %u", (unsigned) t.heap_min_free,
             (unsigned) t.stack_min_free, (unsigned) t.intr_stack_min_free);
  }
  this->log_finding_();
  if (request->error != ESP_OK) {
    ESP_LOGE(TAG, "TEE reports %s (0x%X)", esp_err_to_name(request->error), (unsigned) request->error);
    this->fire_error_(event, "tee_error", nonce);
    return;
  }
  const std::string data = base64_encode(request->output, request->output_len);
  if (request->identity) {
#ifdef ATTESTATION_INTERVAL_MAX
    this->fire_homeassistant_event(event, {{"identity", data}, {"interval_max", ATTESTATION_INTERVAL_MAX}});
#else
    this->fire_homeassistant_event(event, {{"identity", data}});
#endif
  } else {
    this->fire_homeassistant_event(event, {{"nonce", nonce}, {"token", data}});
  }
}

void AttestationComponent::fire_error_(const char *event, const char *text, const std::string &nonce) {
  this->fire_homeassistant_event(event, {{"error", text}, {"nonce", nonce}});
}

#ifdef USE_OTA_STATE_LISTENER
void AttestationComponent::on_ota_global_state(ota::OTAState state, float progress, uint8_t error,
                                               ota::OTAComponent *component) {
  if (state != ota::OTA_COMPLETED)
    return;
  const esp_partition_t *running = esp_ota_get_running_partition();
  const esp_partition_t *updated = esp_ota_get_boot_partition();
  if (running == nullptr || updated == nullptr || running == updated)
    return;

  // First back to the running app: if the TEE installation aborts, the device boots as before.
  watchdog::WatchdogManager watchdog(30000);
  UpdateKind kind = UpdateKind::APP;
  esp_err_t err = esp_ota_set_boot_partition(running);
  if (err == ESP_OK)
    err = apply_tee_update(updated, kind);
  if (kind == UpdateKind::TEE) {
    // The slot does not contain an app. Without an image header the bootloader cannot start it by accident.
    esp_partition_erase_range(updated, 0, updated->erase_size);
  } else if (err == ESP_OK) {
    err = esp_ota_set_boot_partition(updated);
  }
  if (err != ESP_OK) {
    ESP_LOGE(TAG, "Update discarded, the previous firmware will start again: %s", esp_err_to_name(err));
  }
}
#endif

}  // namespace esphome::attestation
