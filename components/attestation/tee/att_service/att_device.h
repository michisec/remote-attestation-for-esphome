#pragma once
#include "att_token.h"

// Creates the boot seed. Called once at boot, before the REE runs.
void att_device_boot(void);

// Makes sure that key, UEID and signature nonces come from good randomness.
// Must be repeated until *done is set.
esp_err_t att_seed_step(bool *done);

// Copies the boot seed, creates UEID and signing key if they are missing, and loads the UEID.
esp_err_t att_provision(uint8_t ueid[ATT_UEID_SIZE], uint8_t bootseed[ATT_BOOTSEED_SIZE]);

// Reads the hardening state from the eFuses. An eFuse is never written.
void att_read_hardening(att_evidence_t *e);
