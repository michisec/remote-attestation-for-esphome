#pragma once

#include <atomic>
#include <memory>
#include <string>

#include "att_abi.h"
#include "esphome/components/api/custom_api_device.h"
#include "esphome/core/component.h"
#include "esphome/core/defines.h"
#ifdef USE_OTA_STATE_LISTENER
#include "esphome/components/ota/ota_backend.h"
#endif

namespace esphome::attestation {

/// A running request. Belongs to the task until `done` is set, then to the main loop.
struct Request {
  uint8_t nonce[ATT_NONCE_SIZE];
  bool identity;  // only query key and UEID, without a token
  uint8_t output[ATT_MAX_TOKEN_SIZE];
  size_t output_len;
  int error;
  uint32_t duration_ms;
  uint32_t longest_call_us;
  uint32_t steps;
  uint32_t longest_step;  // 0: signature or another call outside the measurement
  std::atomic<bool> done{false};
};

/// Transport only: passes the nonce to the TEE and the finished token to Home Assistant.
class AttestationComponent : public Component,
                             public api::CustomAPIDevice
#ifdef USE_OTA_STATE_LISTENER
    ,
                             public ota::OTAGlobalStateListener
#endif
{
 public:
  void setup() override;
  void loop() override;
  void dump_config() override;
#ifdef USE_MDNS
  /// The component that registers the network services: mDNS, or the SRP client with Thread.
  void set_announcer(Component *announcer) { this->announcer_ = announcer; }
#endif
#ifdef USE_OTA_STATE_LISTENER
  void on_ota_global_state(ota::OTAState state, float progress, uint8_t error, ota::OTAComponent *component) override;
#endif

 protected:
  void on_attest_(std::string nonce);
  void on_identity_();
  void start_(std::unique_ptr<Request> request);
  void announce_();
  void log_finding_();
  void fire_error_(const char *event, const char *text, const std::string &nonce);

  att_tee_info_t tee_info_{};
  std::unique_ptr<Request> request_;
#ifdef USE_MDNS
  Component *announcer_{nullptr};
#endif
};

}  // namespace esphome::attestation
