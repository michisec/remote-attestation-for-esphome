#pragma once
// Hardware access of the runtime checks, replaced by mocks on the PC.
#include <stdbool.h>
#include <stdint.h>

// Read pointer to REE SRAM, or NULL if the range is not entirely inside it.
const void *att_hw_ree(uint32_t address, uint32_t len);

// MMU entries of the flash window that belong to the REE. 0 means: not mapped.
uint32_t att_hw_mmu_first(void);
uint32_t att_hw_mmu_end(void);
uint32_t att_hw_mmu_entry(uint32_t entry);

// PMP: 16 addresses, then 4 configuration registers
#define ATT_PMP_REGS 20
void att_hw_read_pmp(uint32_t regs[ATT_PMP_REGS]);
bool att_hw_lp_ram_executable(void);

uint32_t att_hw_ree_vector_table(void);
uint32_t att_hw_ree_interrupt_table(void);  // only with CLIC, see att_policy.h

void att_hw_start_timer(void);  // does nothing if it is already running
// Stops the REE for a step that comes from a service. In the interrupt it is already stopped.
uint32_t att_hw_stop_ree(void);
void att_hw_resume_ree(uint32_t state);

void att_hw_boot(void);  // prepares the checks, before the REE runs
void att_check_mmu_snapshot(void);  // at boot, before the REE runs
