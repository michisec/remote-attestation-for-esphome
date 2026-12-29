// Timer, entry points in TEE startup and register access for the runtime checks.
#include "att_hw.h"

#include "att_runtime.h"
#include "esp_attr.h"
#include "esp_rom_sys.h"
#include "esp_tee.h"
#include "esp_tee_flash.h"
#include "esp_tee_intr.h"
#include "esp_tee_intr_defs.h"
#include "esp_tee_memory_utils.h"
#include "hal/mmu_ll.h"
#include "hal/timer_ll.h"
#include "hal/timg_ll.h"
#include "psa/crypto.h"
#include "riscv/csr.h"
#include "riscv/encoding.h"
#include "sdkconfig.h"
#include "soc/interrupts.h"
#include "soc/soc.h"
#include "soc/spi_mem_reg.h"

// --- Differences between the chips ---
#if CONFIG_IDF_TARGET_ESP32C6
#include "soc/extmem_reg.h"
#include "soc/plic_reg.h"
#define XTAL_MHZ 40
#define CACHE_CTRL_REG EXTMEM_L1_CACHE_CTRL_REG
#define CACHE_SHUT (EXTMEM_L1_CACHE_SHUT_IBUS | EXTMEM_L1_CACHE_SHUT_DBUS)
#define LP_RAM_PMP_ENTRY 9  // from esp_tee_pmp_pma_prot_cfg.c
#elif CONFIG_IDF_TARGET_ESP32C5
#include "riscv/csr_clic.h"
#include "soc/cache_reg.h"
#include "soc/pcr_reg.h"
#define XTAL_MHZ REG_GET_FIELD(PCR_SYSCLK_CONF_REG, PCR_CLK_XTAL_FREQ)  // 40 or 48, read only
#define CACHE_CTRL_REG CACHE_L1_CACHE_CTRL_REG
#define CACHE_SHUT (CACHE_L1_CACHE_SHUT_BUS0 | CACHE_L1_CACHE_SHUT_BUS1)
#define LP_RAM_PMP_ENTRY 11
#elif CONFIG_IDF_TARGET_ESP32H2
#include "soc/cache_reg.h"
#include "soc/plic_reg.h"
#define XTAL_MHZ 32
#define CACHE_CTRL_REG CACHE_L1_CACHE_CTRL_REG
#define CACHE_SHUT (CACHE_L1_CACHE_SHUT_BUS0 | CACHE_L1_CACHE_SHUT_BUS1)
#define LP_RAM_PMP_ENTRY 8
#define TEE_SECURE_INT_APM_MASK_1 0  // all APM sources are in the first register
#else
#error "attestation: the runtime checks do not know this chip"
#endif

// --- Timer: TG1/T0 at 1 kHz. ESP-IDF puts the first GPTimer of the REE in TG0/T0. ---
#define TIMER_GROUP 1
#define TIMER (&TIMERG1)
#define TIMER_SOURCE ETS_TG1_T0_LEVEL_INTR_SOURCE
#define TIMER_STATUS_REG (INTMTX_STATUS_REG_0 + 4 * (TIMER_SOURCE / 32))
#define RETRY_MS 1

extern uint32_t _s_svc_lock;  // esp_tee_vectors_plic.S: 1 while a service is running

static void IRAM_ATTR set_alarm(uint64_t at) {
  timer_ll_set_alarm_value(TIMER, 0, at);
  timer_ll_enable_alarm(TIMER, 0, true);
}

void att_hw_start_timer(void) {
  _timg_ll_enable_bus_clock(TIMER_GROUP, true);
  const bool armed = TIMER->hw_timer[0].config.tx_alarm_en || (TIMER->int_raw_timers.val & 1);
  if (TIMER->hw_timer[0].config.tx_en && (TIMER->int_ena_timers.val & 1) && armed) {
    return;
  }
  // No reset of the group: the interrupt watchdog of the REE runs in it as well.
  timer_ll_enable_counter(TIMER, 0, false);
  timer_ll_set_clock_source(TIMER_GROUP, 0, GPTIMER_CLK_SRC_XTAL);
  timer_ll_enable_clock(TIMER_GROUP, 0, true);
  timer_ll_set_clock_prescale(TIMER, 0, XTAL_MHZ * 1000);
  timer_ll_set_count_direction(TIMER, 0, GPTIMER_COUNT_UP);
  timer_ll_enable_auto_reload(TIMER, 0, false);
  timer_ll_set_reload_value(TIMER, 0, 0);
  timer_ll_trigger_soft_reload(TIMER, 0);
  timer_ll_clear_intr_status(TIMER, TIMER_LL_EVENT_ALARM(0));
  att_runtime_reset_clock();
  esp_tee_protect_intr_src(TIMER_SOURCE);
  esp_rom_route_intr_matrix(0, TIMER_SOURCE, TEE_SECURE_INUM);
  timer_ll_enable_intr(TIMER, TIMER_LL_EVENT_ALARM(0), true);
  set_alarm(RETRY_MS);
  timer_ll_enable_counter(TIMER, 0, true);
}

// No critical section and no interrupt handler of the REE
static bool IRAM_ATTR ree_interruptible(void) {
#if CONFIG_SOC_INT_CLIC_SUPPORTED
  // Handlers do not raise the threshold here, the level of the running one is in uintstatus.
  return RV_READ_CSR(UINTSTATUS_CSR) == 0 && CLIC_THRESH_TO_INT(RV_READ_CSR(UINTTHRESH_CSR)) == 0;
#else
  return REG_READ(PLIC_UXINT_THRESH_REG) <= 1;
#endif
}

// May we check now? Everything here is in internal RAM, because the flash cache can be disabled.
static bool IRAM_ATTR ree_at_rest(void) {
  if (_s_svc_lock != 0) {
    return false;  // The TEE itself is in the middle of a service
  }
  if (REG_READ(CACHE_CTRL_REG) & CACHE_SHUT) {
    return false;  // The REE is writing to flash right now
  }
  // Critical section, interrupt or suspended scheduler: the task lists can be incomplete.
  return ree_interruptible() && !att_runtime_scheduler_suspended();
}

void __real_esp_tee_global_interrupt_handler(intptr_t sp, int mcause);

void IRAM_ATTR __wrap_esp_tee_global_interrupt_handler(intptr_t sp, int mcause) {
  // APM violations arrive on a different stack and always go first.
  const bool apm = (REG_READ(INTMTX_STATUS_REG_0) & TEE_SECURE_INT_APM_MASK_0) ||
                   (REG_READ(INTMTX_STATUS_REG_1) & TEE_SECURE_INT_APM_MASK_1);
  if (apm || !(REG_READ(TIMER_STATUS_REG) & BIT(TIMER_SOURCE % 32))) {
    __real_esp_tee_global_interrupt_handler(sp, mcause);
    return;
  }
  timer_ll_clear_intr_status(TIMER, TIMER_LL_EVENT_ALARM(0));
  timer_ll_trigger_soft_capture(TIMER, 0);
  const uint64_t now = timer_ll_get_counter_value(TIMER, 0);
  const uint32_t delay = ree_at_rest() ? att_runtime_tick(now) : RETRY_MS;
  timer_ll_trigger_soft_capture(TIMER, 0);
  set_alarm(timer_ll_get_counter_value(TIMER, 0) + delay);
}

uint32_t att_hw_stop_ree(void) {
  const uint32_t state = RV_READ_CSR(mstatus) & MSTATUS_MIE;
  RV_CLEAR_CSR(mstatus, MSTATUS_MIE);
  return state;
}

void att_hw_resume_ree(uint32_t state) { RV_SET_CSR(mstatus, state); }

// --- TEE startup ---

// Everything is initialized and the app is mapped, but the REE is not running yet.
esp_err_t __real_esp_tee_flash_set_running_ree_partition(uint32_t paddr);

esp_err_t __wrap_esp_tee_flash_set_running_ree_partition(uint32_t paddr) {
  const esp_err_t err = __real_esp_tee_flash_set_running_ree_partition(paddr);
  if (err != ESP_OK) {
    return err;
  }
  att_check_mmu_snapshot();
  const uint32_t size = ATT_POLICY_FLASH_OFFSET + ATT_POLICY_MAX_SIZE;
  const uint8_t *app = esp_tee_flash_mmap(esp_tee_flash_get_running_ree_partition()->pos.offset, size);
  if (app != NULL) {
    att_runtime_set_policy(app + ATT_POLICY_FLASH_OFFSET, ATT_POLICY_MAX_SIZE);
    esp_tee_flash_munmap(app);
  }
  uint8_t secret[ATT_HASH_SIZE];
  if (psa_generate_random(secret, sizeof(secret)) == PSA_SUCCESS) {
    att_runtime_seed(secret);
  }
  return ESP_OK;
}

// ESP-IDF lets the REE execute code from LP RAM, which the REE itself can write. We set the entry
// beforehand without execute permission and lock it, so setting it later has no effect.
void __real_esp_tee_configure_region_protection(void);

void __wrap_esp_tee_configure_region_protection(void) {
  const uint32_t address = PMPADDR_NAPOT(SOC_RTC_IRAM_LOW, SOC_RTC_IRAM_HIGH);
  PMP_ENTRY_CFG_RESET(LP_RAM_PMP_ENTRY);
  PMP_ENTRY_SET(LP_RAM_PMP_ENTRY, address, PMP_NAPOT | PMP_L | PMP_R | PMP_W);
  __real_esp_tee_configure_region_protection();
}

// --- Reads for the checks ---

const void *IRAM_ATTR att_hw_ree(uint32_t address, uint32_t len) {
  if (address % 4 != 0 || address < SOC_NS_IDRAM_START || address >= SOC_NS_IDRAM_END || len > SOC_NS_IDRAM_END - address) {
    return NULL;
  }
  return (const void *) address;
}

uint32_t att_hw_mmu_first(void) { return mmu_ll_get_entry_id(0, SOC_S_IROM_HIGH); }
uint32_t att_hw_mmu_end(void) { return mmu_ll_get_entry_id(0, SOC_S_MMU_MMAP_RESV_START_VADDR); }
uint32_t att_hw_mmu_entry(uint32_t entry) {
  REG_WRITE(SPI_MEM_MMU_ITEM_INDEX_REG(0), entry);
  const uint32_t raw = REG_READ(SPI_MEM_MMU_ITEM_CONTENT_REG(0));
  // With the valid bit, otherwise flash page 0 would look like "not mapped". Below it are the page number and
  // on chips with PSRAM the selection of the memory.
  return raw & SOC_MMU_VALID ? raw & (SOC_MMU_VALID | (SOC_MMU_VALID - 1)) : 0;
}

void att_hw_read_pmp(uint32_t regs[ATT_PMP_REGS]) {
#define READ(i, csr) regs[i] = RV_READ_CSR(csr)
  READ(0, pmpaddr0), READ(1, pmpaddr1), READ(2, pmpaddr2), READ(3, pmpaddr3), READ(4, pmpaddr4);
  READ(5, pmpaddr5), READ(6, pmpaddr6), READ(7, pmpaddr7), READ(8, pmpaddr8), READ(9, pmpaddr9);
  READ(10, pmpaddr10), READ(11, pmpaddr11), READ(12, pmpaddr12), READ(13, pmpaddr13), READ(14, pmpaddr14);
  READ(15, pmpaddr15), READ(16, pmpcfg0), READ(17, pmpcfg1), READ(18, pmpcfg2), READ(19, pmpcfg3);
#undef READ
}

bool att_hw_lp_ram_executable(void) {
  return (RV_READ_CSR(pmpcfg2) >> (8 * (LP_RAM_PMP_ENTRY - 8))) & PMP_X;
}

#if CONFIG_SOC_INT_CLIC_SUPPORTED
uint32_t att_hw_ree_vector_table(void) { return RV_READ_CSR(utvec) & ~0x3Fu; }  // the lower bits are the mode
uint32_t att_hw_ree_interrupt_table(void) { return RV_READ_CSR(UTVT_CSR); }
#else
uint32_t att_hw_ree_vector_table(void) { return RV_READ_CSR(utvec) & ~3u; }
#endif
