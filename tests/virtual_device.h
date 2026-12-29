#pragma once
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include "esphome/core/alloc_helpers.h"

/// Runs att_host and returns its hex output as Base64.
inline std::string att_host(const std::string &command) {
  for (char c : command) {
    if (!isalnum(c) && c != ':') return "";
  }
  FILE *p = popen((std::string(getenv("ATT_HOST")) + " " + command).c_str(), "r");
  if (p == nullptr) return "";
  std::vector<uint8_t> out;
  unsigned byte;
  while (fscanf(p, "%2x", &byte) == 1) out.push_back(static_cast<uint8_t>(byte));
  pclose(p);
  return esphome::base64_encode(out);
}
