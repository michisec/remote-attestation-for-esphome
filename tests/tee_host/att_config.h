#pragma once
#define ATT_KEY_ID "att_key0"
#define ATT_OEMID {0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22}
#define ATT_COLLECTORS &att_collect_app_hash, &att_collect_tee_hash
#ifdef TEST_RUNTIME
#define ATT_CHECKS &att_check_iram, &att_check_mmu, &att_check_tasks, &att_check_vtables,
#define ATT_RUNTIME 4
#else
#define ATT_CHECKS
#define ATT_RUNTIME 0
#endif
#define ATT_INTERVAL_MIN_MS 30000u
#define ATT_INTERVAL_MAX_MS 120000u
