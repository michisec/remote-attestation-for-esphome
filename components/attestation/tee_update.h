#pragma once
#include <esp_err.h>
#include <esp_partition.h>

namespace esphome::attestation {

enum class UpdateKind {
  APP,  ///< `updated` contains an app, the matching TEE is installed
  TEE,  ///< `updated` only contained a TEE, the running app stays
};

/// Evaluates the trailer from bundle_tee.py and installs the TEE if it has changed.
esp_err_t apply_tee_update(const esp_partition_t *updated, UpdateKind &kind);

}  // namespace esphome::attestation
