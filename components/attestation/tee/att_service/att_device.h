#pragma once
#include "att_token.h"

// Makes sure that key, UEID and signature nonces come from good randomness.
// Must be repeated until *done is set.
esp_err_t att_seed_step(bool *done);

// Creates UEID and signing key if they are missing, and loads the UEID.
esp_err_t att_provision(uint8_t ueid[ATT_UEID_SIZE]);

// Reads the hardening state from the eFuses. An eFuse is never written.
void att_read_hardening(att_evidence_t *e);
