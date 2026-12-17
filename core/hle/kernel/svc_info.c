/**
 * GetInfo. See svc_info.h for the ABI and the answered types.
 */
#include "hle/kernel/svc_info.h"

#include "common/layout.h"
#include "common/log.h"
#include "hle/kernel/handle_table.h"
#include "hle/kernel/page_allocator.h"
#include "hle/kernel/scheduler.h"

/* libnx's InfoType values. */
enum {
  INFO_CORE_MASK = 0,
  INFO_PRIORITY_MASK = 1,
  INFO_ALIAS_REGION_ADDRESS = 2,
  INFO_ALIAS_REGION_SIZE = 3,
  INFO_HEAP_REGION_ADDRESS = 4,
  INFO_HEAP_REGION_SIZE = 5,
  INFO_TOTAL_MEMORY_SIZE = 6,
  INFO_USED_MEMORY_SIZE = 7,
  INFO_DEBUGGER_ATTACHED = 8,
  INFO_RANDOM_ENTROPY = 11,
  INFO_ASLR_REGION_ADDRESS = 12,
  INFO_ASLR_REGION_SIZE = 13,
  INFO_STACK_REGION_ADDRESS = 14,
  INFO_STACK_REGION_SIZE = 15,
  INFO_PROGRAM_ID = 18,
  INFO_TOTAL_NON_SYSTEM_MEMORY_SIZE = 21,
  INFO_USED_NON_SYSTEM_MEMORY_SIZE = 22,
  INFO_IS_APPLICATION = 23,
  /* Horizon's other types: 0..INFO_LAST_DEFINED, and the thread-tick
   * types from INFO_THREAD_TICK_FIRST. */
  INFO_LAST_DEFINED = 27
};
#define INFO_THREAD_TICK_FIRST 0xF0000000u
#define INFO_THREAD_TICK_LAST 0xF0000002u
#define INFO_IS_APPLICATION_VALUE 1u

typedef enum Info_Handle_Rule { NEEDS_PROCESS, NEEDS_ZERO } Info_Handle_Rule;

static bool answered(uint32_t type, Info_Handle_Rule *rule) {
  switch (type) {
  case INFO_DEBUGGER_ATTACHED:
  case INFO_RANDOM_ENTROPY:
    *rule = NEEDS_ZERO;
    return true;
  case INFO_CORE_MASK:
  case INFO_PRIORITY_MASK:
  case INFO_ALIAS_REGION_ADDRESS:
  case INFO_ALIAS_REGION_SIZE:
  case INFO_HEAP_REGION_ADDRESS:
  case INFO_HEAP_REGION_SIZE:
  case INFO_TOTAL_MEMORY_SIZE:
  case INFO_USED_MEMORY_SIZE:
  case INFO_ASLR_REGION_ADDRESS:
  case INFO_ASLR_REGION_SIZE:
  case INFO_STACK_REGION_ADDRESS:
  case INFO_STACK_REGION_SIZE:
  case INFO_PROGRAM_ID:
  case INFO_TOTAL_NON_SYSTEM_MEMORY_SIZE:
  case INFO_USED_NON_SYSTEM_MEMORY_SIZE:
  case INFO_IS_APPLICATION:
    *rule = NEEDS_PROCESS;
    return true;
  default:
    return false;
  }
}

static bool defined(uint32_t type) {
  return type <= INFO_LAST_DEFINED ||
         (type >= INFO_THREAD_TICK_FIRST && type <= INFO_THREAD_TICK_LAST);
}

/* Bits highest..lowest set: the priorities the npdm allows. */
static uint64_t priority_mask(const NPDM_Kernel_Capabilities *caps) {
  uint64_t mask = 0;
  for (uint32_t p = caps->highest_priority; p <= caps->lowest_priority; p++) {
    mask |= (uint64_t)1 << p;
  }
  return mask;
}

static uint64_t used_memory(const HLE_Context *context) {
  return context->pages ? context->pages->used_bytes : 0;
}

static uint64_t value_of(const HLE_Context *context, uint32_t type, uint64_t sub_id) {
  const Process *process = context->process;
  const Address_Space *as = &process->address_space;
  switch (type) {
  case INFO_CORE_MASK:
    return context->scheduler ? context->scheduler->config.core_mask : 0;
  case INFO_PRIORITY_MASK:
    return priority_mask(&process->npdm.capabilities);
  case INFO_ALIAS_REGION_ADDRESS:
    return as->alias.base;
  case INFO_ALIAS_REGION_SIZE:
    return as->alias.size;
  case INFO_HEAP_REGION_ADDRESS:
    return as->heap.base;
  case INFO_HEAP_REGION_SIZE:
    return as->heap.size;
  case INFO_TOTAL_MEMORY_SIZE:
  case INFO_TOTAL_NON_SYSTEM_MEMORY_SIZE:
    return LAYOUT_GUEST_RAM_APPLICATION_POOL_SIZE;
  case INFO_USED_MEMORY_SIZE:
  case INFO_USED_NON_SYSTEM_MEMORY_SIZE:
    return used_memory(context);
  case INFO_DEBUGGER_ATTACHED:
    return 0;
  case INFO_RANDOM_ENTROPY:
    return process->entropy[sub_id];
  case INFO_ASLR_REGION_ADDRESS:
    return as->aslr.base;
  case INFO_ASLR_REGION_SIZE:
    return as->aslr.size;
  case INFO_STACK_REGION_ADDRESS:
    return as->stack.base;
  case INFO_STACK_REGION_SIZE:
    return as->stack.size;
  case INFO_PROGRAM_ID:
    return process->npdm.program_id;
  case INFO_IS_APPLICATION:
    return INFO_IS_APPLICATION_VALUE;
  default:
    return 0;
  }
}

void hle_svc_get_info(HLE_Context *context, CPU_State *cpu_state) {
  CPU_Register_File *regs = context->cpu_backend->get_register_file(cpu_state);
  const uint32_t type = (uint32_t)regs->x[1];
  const uint32_t handle = (uint32_t)regs->x[2];
  const uint64_t sub_id = regs->x[3];

  Info_Handle_Rule rule = NEEDS_PROCESS;
  if (!answered(type, &rule)) {
    if (!defined(type)) {
      regs->x[0] = HLE_RESULT_INVALID_ENUM_VALUE;
      return;
    }
    log_warn("[hle] GetInfo type 0x%x (handle 0x%x, sub-id 0x%llx) - unimplemented", type, handle,
             (unsigned long long)sub_id);
    regs->x[0] = HLE_RESULT_NOT_IMPLEMENTED;
    return;
  }
  const uint32_t expected = rule == NEEDS_ZERO ? 0u : HANDLE_PSEUDO_CURRENT_PROCESS;
  if (handle != expected || !context->process) {
    regs->x[0] = HLE_RESULT_INVALID_HANDLE;
    return;
  }
  const uint64_t sub_id_limit = type == INFO_RANDOM_ENTROPY ? PROCESS_ENTROPY_WORDS : 1u;
  if (sub_id >= sub_id_limit) {
    regs->x[0] = HLE_RESULT_INVALID_COMBINATION;
    return;
  }
  regs->x[0] = HLE_RESULT_SUCCESS;
  regs->x[1] = value_of(context, type, sub_id);
}
