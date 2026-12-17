/**
 * GetInfo (SVC 0x29), DESIGN.md §12 (v3.51).
 *
 * ABI: W1 = info type, W2 = handle, X3 = sub-id. Out: W0 = result,
 * X1 = the value (written only on success).
 *
 * Answered types (libnx's InfoType names). Every one of these takes the
 * current-process pseudo-handle (0xFFFF8001) and sub-id 0, except
 * DebuggerAttached and RandomEntropy, which take handle 0:
 *    0 CoreMask              the cores the process may use
 *    1 PriorityMask          bit n set = priority n allowed (npdm range)
 *    2 AliasRegionAddress    3 AliasRegionSize
 *    4 HeapRegionAddress     5 HeapRegionSize
 *    6 TotalMemorySize       the application pool (layout.h)
 *    7 UsedMemorySize        guest physical pages in use (page_allocator)
 *    8 DebuggerAttached      0
 *   11 RandomEntropy         sub-id 0..3: Process.entropy (process.h)
 *   12 AslrRegionAddress    13 AslrRegionSize
 *   14 StackRegionAddress   15 StackRegionSize
 *   18 ProgramId             the npdm's program id
 *   21 TotalNonSystemMemorySize, 22 UsedNonSystemMemorySize: as 6 and 7
 *   23 IsApplication         1
 * Region answers come from Process.address_space, the layout the
 * bootstrap mapped (address_space.h): one source of truth.
 *
 * Results:
 *   InvalidHandle       a process type without the current-process
 *                       pseudo-handle; DebuggerAttached or RandomEntropy
 *                       with a non-zero handle
 *   InvalidCombination  a sub-id other than 0 (RandomEntropy: above 3)
 *   InvalidEnumValue    a type Horizon does not define
 *   NotImplemented      a type Horizon defines that Voland does not
 *                       answer yet (logged, the §12 unimplemented policy)
 * The handle and sub-id rules and the set of defined types are recalled
 * from Horizon's behavior and are to be re-checked.
 */
#ifndef SWITCH_HLE_KERNEL_SVC_INFO_H
#define SWITCH_HLE_KERNEL_SVC_INFO_H

#include "cpu/cpu.h"
#include "hle/hle.h"

void hle_svc_get_info(HLE_Context *context, CPU_State *cpu_state);

#endif /* SWITCH_HLE_KERNEL_SVC_INFO_H */
