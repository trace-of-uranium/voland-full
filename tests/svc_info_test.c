/**
 * GetInfo (svc_info.h, v3.51) driven through hle_on_svc as the main
 * thread. Expected values are computed here from the address-space
 * constants (address_space.h), the npdm this test builds and a published
 * SplitMix64 test vector, not read back from the code under test.
 *
 * The npdm allows priorities 28..44 and cores 0..2.
 */
#define CHECK_NAME "svc_info_test"
#include "check.h"

#include "common/layout.h"
#include "emulator.h"
#include "hle/hle.h"
#include "hle/kernel/address_space.h"
#include "hle/kernel/handle_table.h"
#include "hle/loader/nca_parse.h"
#include "loader_fixtures.h"

#include <string.h>

#define PAGE VMM_PAGE_SIZE
#define STACK_BYTES 0x80000u
#define PROGRAM_ID 0x0100000000047000ull
#define MAIN_PRIORITY 44u
#define PRIORITY_HIGHEST 28u
#define CORES_0_TO_2 0x7u
#define ASLR_SEED 0x1234u

#define SVC_SET_HEAP_SIZE 0x01u
#define SVC_GET_INFO 0x29u

/* libnx InfoType values. */
#define INFO_CORE_MASK 0u
#define INFO_PRIORITY_MASK 1u
#define INFO_ALIAS_ADDRESS 2u
#define INFO_ALIAS_SIZE 3u
#define INFO_HEAP_ADDRESS 4u
#define INFO_HEAP_SIZE 5u
#define INFO_TOTAL_MEMORY 6u
#define INFO_USED_MEMORY 7u
#define INFO_DEBUGGER_ATTACHED 8u
#define INFO_RESOURCE_LIMIT 9u
#define INFO_RANDOM_ENTROPY 11u
#define INFO_ASLR_ADDRESS 12u
#define INFO_ASLR_SIZE 13u
#define INFO_STACK_ADDRESS 14u
#define INFO_STACK_SIZE 15u
#define INFO_PROGRAM_ID 18u
#define INFO_TOTAL_NON_SYSTEM 21u
#define INFO_USED_NON_SYSTEM 22u
#define INFO_IS_APPLICATION 23u
#define INFO_FIRST_UNDEFINED 28u
#define INFO_THREAD_TICK_COUNT 0xF0000002u

#define CURRENT_PROCESS 0xFFFF8001u
#define CURRENT_THREAD 0xFFFF8000u
#define MAIN_THREAD_HANDLE 0x8000u

/* (description << 9) | 1, descriptions from libnx result.h. */
#define EXPECT_NOT_IMPLEMENTED 0x4201u     /* 33 */
#define EXPECT_INVALID_HANDLE 0xE401u      /* 114 */
#define EXPECT_INVALID_COMBINATION 0xE801u /* 116 */
#define EXPECT_INVALID_ENUM_VALUE 0xF001u  /* 120 */

/* SplitMix64's first two outputs for seed 0 (the published reference
 * values of the algorithm). */
#define SPLITMIX_SEED0_FIRST 0xE220A8397B1DCDAFull
#define SPLITMIX_SEED0_SECOND 0x6E789E6AA1B965F4ull

#define UNTOUCHED 0x5A5A5A5A5A5A5A5Aull
#define TWO_MIB 0x200000ull

static const uint32_t k_caps[] = {
    0x7u | (MAIN_PRIORITY << 4) | (PRIORITY_HIGHEST << 10) | (0u << 16) | (2u << 24),
    0xFu | (0xFFu << 5)};

static Fixture_Buffer build_program_nca(void) {
  static uint8_t text[PAGE];
  /* Every word `b .`: any thread started anywhere in .text spins. */
  for (size_t i = 0; i + 4 <= sizeof(text); i += 4) {
    text[i] = 0x00;
    text[i + 1] = 0x00;
    text[i + 2] = 0x00;
    text[i + 3] = 0x14;
  }
  Fixture_NSO_Params nso_params;
  memset(&nso_params, 0, sizeof(nso_params));
  nso_params.text = (Fixture_NSO_Segment){text, sizeof(text), 0, false, false};
  static const uint8_t empty_segment[1] = {0};
  nso_params.rodata = (Fixture_NSO_Segment){empty_segment, 0, (uint32_t)sizeof(text), false, false};
  nso_params.data = (Fixture_NSO_Segment){empty_segment, 0, (uint32_t)sizeof(text), false, false};
  uint8_t module_id[0x20];
  memset(module_id, 0xCF, sizeof(module_id));
  nso_params.module_id = module_id;
  Fixture_Buffer nso_image;
  fixture_buffer_init(&nso_image);
  fixture_build_nso(&nso_params, &nso_image);

  Fixture_NPDM_Params npdm_params;
  memset(&npdm_params, 0, sizeof(npdm_params));
  npdm_params.flags = (uint8_t)(0x01 | (3u << 1));
  npdm_params.main_thread_priority = MAIN_PRIORITY;
  npdm_params.main_thread_stack_size = STACK_BYTES;
  npdm_params.name = "SvcInfoTest";
  npdm_params.program_id_min = PROGRAM_ID;
  npdm_params.program_id_max = PROGRAM_ID;
  npdm_params.acid_capabilities = k_caps;
  npdm_params.acid_capability_count = 2;
  npdm_params.program_id = PROGRAM_ID;
  npdm_params.aci0_capabilities = k_caps;
  npdm_params.aci0_capability_count = 2;
  Fixture_Buffer npdm_image;
  fixture_buffer_init(&npdm_image);
  fixture_build_npdm(&npdm_params, &npdm_image);

  Fixture_File files[2] = {
      {EXEFS_FILE_NPDM, npdm_image.bytes, npdm_image.size},
      {EXEFS_FILE_MAIN, nso_image.bytes, nso_image.size},
  };
  Fixture_Buffer exefs_image;
  fixture_buffer_init(&exefs_image);
  fixture_build_pfs0(files, 2, &exefs_image);

  Fixture_NCA_Section sections[4];
  memset(sections, 0, sizeof(sections));
  sections[0] = (Fixture_NCA_Section){true, FIXTURE_NCA_FS_TYPE_PFS0, FIXTURE_NCA_HASH_SHA256, 3,
                                      &exefs_image, 0x200};
  Fixture_Buffer nca_image;
  fixture_buffer_init(&nca_image);
  fixture_build_nca(NCA_MAGIC_NCA3, 0, PROGRAM_ID, sections, &nca_image);

  fixture_buffer_free(&nso_image);
  fixture_buffer_free(&npdm_image);
  fixture_buffer_free(&exefs_image);
  return nca_image;
}


typedef struct Test_Env {
  Emulator emu;
  const Byte_Source *nca;
} Test_Env;

static Test_Env g_env;

static CPU_Register_File *main_regs(Test_Env *env) {
  return env->emu.cpu_backend->get_register_file(env->emu.main_thread.cpu_state);
}

typedef struct Info {
  uint32_t result;
  uint64_t value;
} Info;

static Info get_info(Test_Env *env, uint32_t type, uint32_t handle, uint64_t sub_id) {
  CPU_Register_File *r = main_regs(env);
  r->x[0] = UNTOUCHED;
  r->x[1] = type;
  r->x[2] = handle;
  r->x[3] = sub_id;
  env->emu.scheduler.current = &env->emu.main_thread;
  hle_on_svc(env->emu.main_thread.cpu_state, SVC_GET_INFO, &env->emu.hle);
  env->emu.scheduler.current = NULL;
  return (Info){(uint32_t)r->x[0], r->x[1]};
}

static uint64_t ok_info(Test_Env *env, uint32_t type) {
  const Info info = get_info(env, type, CURRENT_PROCESS, 0);
  CHECK(info.result == HLE_RESULT_SUCCESS);
  return info.value;
}

static void load(Test_Env *env, uint64_t seed) {
  emulator_unload_program(&env->emu);
  CHECK_OK(emulator_load_program(&env->emu, env->nca, seed));
}

/* The regions follow the code region in a fixed order (address_space.h). */
static void check_regions(Test_Env *env) {
  const uint64_t code_base = env->emu.process.entry_point;
  CHECK(ok_info(env, INFO_ASLR_ADDRESS) == ADDRESS_SPACE_39_START);
  CHECK(ok_info(env, INFO_ASLR_SIZE) == ADDRESS_SPACE_39_END - ADDRESS_SPACE_39_START);
  const uint64_t alias = ok_info(env, INFO_ALIAS_ADDRESS);
  CHECK(alias > code_base && alias % PAGE == 0);
  CHECK(ok_info(env, INFO_ALIAS_SIZE) == ADDRESS_SPACE_39_ALIAS_SIZE);
  const uint64_t heap = ok_info(env, INFO_HEAP_ADDRESS);
  CHECK(heap == alias + ADDRESS_SPACE_39_ALIAS_SIZE);
  CHECK(ok_info(env, INFO_HEAP_SIZE) == ADDRESS_SPACE_39_HEAP_SIZE);
  const uint64_t stack = ok_info(env, INFO_STACK_ADDRESS);
  CHECK(stack == heap + ADDRESS_SPACE_39_HEAP_SIZE);
  CHECK(ok_info(env, INFO_STACK_SIZE) == ADDRESS_SPACE_39_STACK_SIZE);
  /* The main thread's stack lies inside the stack region. */
  const uint64_t sp = env->emu.process.main_thread_stack.base;
  CHECK(sp >= stack && sp + STACK_BYTES <= stack + ADDRESS_SPACE_39_STACK_SIZE);
}

static void test_process_values(Test_Env *env) {
  load(env, 0);
  CHECK(ok_info(env, INFO_CORE_MASK) == CORES_0_TO_2);
  const uint64_t priorities =
      (((uint64_t)1 << (MAIN_PRIORITY + 1)) - 1) & ~(((uint64_t)1 << PRIORITY_HIGHEST) - 1);
  CHECK(ok_info(env, INFO_PRIORITY_MASK) == priorities);
  CHECK(ok_info(env, INFO_PROGRAM_ID) == PROGRAM_ID);
  CHECK(ok_info(env, INFO_IS_APPLICATION) == 1);
  /* No ASLR: code at the start of the space. */
  CHECK(env->emu.process.entry_point == ADDRESS_SPACE_39_START);
  check_regions(env);

  /* Memory: the application pool, and pages in use growing with the heap. */
  CHECK(ok_info(env, INFO_TOTAL_MEMORY) == LAYOUT_GUEST_RAM_APPLICATION_POOL_SIZE);
  CHECK(ok_info(env, INFO_TOTAL_NON_SYSTEM) == LAYOUT_GUEST_RAM_APPLICATION_POOL_SIZE);
  const uint64_t used = ok_info(env, INFO_USED_MEMORY);
  CHECK(used >= STACK_BYTES && used % PAGE == 0);
  CHECK(ok_info(env, INFO_USED_NON_SYSTEM) == used);
  CPU_Register_File *r = main_regs(env);
  r->x[1] = TWO_MIB;
  hle_on_svc(env->emu.main_thread.cpu_state, SVC_SET_HEAP_SIZE, &env->emu.hle);
  CHECK(r->x[0] == HLE_RESULT_SUCCESS);
  CHECK(r->x[1] == ok_info(env, INFO_HEAP_ADDRESS)); /* the heap starts its region */
  CHECK(ok_info(env, INFO_USED_MEMORY) == used + TWO_MIB);

  /* With ASLR the code moves and the regions move with it. */
  load(env, ASLR_SEED);
  CHECK(env->emu.process.entry_point != ADDRESS_SPACE_39_START);
  check_regions(env);
}

static void test_entropy(Test_Env *env) {
  load(env, 0);
  uint64_t words[4];
  for (uint32_t i = 0; i < 4; i++) {
    const Info info = get_info(env, INFO_RANDOM_ENTROPY, 0, i);
    CHECK(info.result == HLE_RESULT_SUCCESS);
    words[i] = info.value;
  }
  CHECK(words[0] == SPLITMIX_SEED0_FIRST);
  CHECK(words[1] == SPLITMIX_SEED0_SECOND);
  CHECK(words[2] != words[1] && words[3] != words[2] && words[3] != words[0]);
  /* Same seed, same words; another seed, other words. */
  load(env, 0);
  CHECK(get_info(env, INFO_RANDOM_ENTROPY, 0, 3).value == words[3]);
  load(env, ASLR_SEED);
  CHECK(get_info(env, INFO_RANDOM_ENTROPY, 0, 0).value != words[0]);
  /* Rejections: sub-id 4, a process handle. */
  Info info = get_info(env, INFO_RANDOM_ENTROPY, 0, 4);
  CHECK(info.result == EXPECT_INVALID_COMBINATION && info.value == INFO_RANDOM_ENTROPY);
  CHECK(get_info(env, INFO_RANDOM_ENTROPY, CURRENT_PROCESS, 0).result == EXPECT_INVALID_HANDLE);
  /* DebuggerAttached: handle 0, answer 0. */
  info = get_info(env, INFO_DEBUGGER_ATTACHED, 0, 0);
  CHECK(info.result == HLE_RESULT_SUCCESS && info.value == 0);
  CHECK(get_info(env, INFO_DEBUGGER_ATTACHED, CURRENT_PROCESS, 0).result == EXPECT_INVALID_HANDLE);
  CHECK(get_info(env, INFO_DEBUGGER_ATTACHED, 0, 1).result == EXPECT_INVALID_COMBINATION);
}

static void test_rejections(Test_Env *env) {
  load(env, 0);
  /* A process type wants the current-process pseudo-handle. On failure X1
   * still holds the type the caller passed. */
  const uint32_t not_process[] = {0, CURRENT_THREAD, MAIN_THREAD_HANDLE, CURRENT_PROCESS + 1};
  for (uint32_t i = 0; i < sizeof(not_process) / sizeof(not_process[0]); i++) {
    const Info info = get_info(env, INFO_HEAP_ADDRESS, not_process[i], 0);
    CHECK(info.result == EXPECT_INVALID_HANDLE && info.value == INFO_HEAP_ADDRESS);
  }
  CHECK(get_info(env, INFO_CORE_MASK, 0, 0).result == EXPECT_INVALID_HANDLE);
  CHECK(get_info(env, INFO_HEAP_SIZE, CURRENT_PROCESS, 1).result == EXPECT_INVALID_COMBINATION);
  CHECK(get_info(env, INFO_PROGRAM_ID, CURRENT_PROCESS, 1).result == EXPECT_INVALID_COMBINATION);
  /* A type Horizon defines that Voland does not answer yet. */
  CHECK(get_info(env, INFO_RESOURCE_LIMIT, 0, 0).result == EXPECT_NOT_IMPLEMENTED);
  CHECK(get_info(env, INFO_THREAD_TICK_COUNT, CURRENT_THREAD, 0).result == EXPECT_NOT_IMPLEMENTED);
  /* Types Horizon does not define. */
  CHECK(get_info(env, INFO_FIRST_UNDEFINED, CURRENT_PROCESS, 0).result ==
        EXPECT_INVALID_ENUM_VALUE);
  CHECK(get_info(env, INFO_THREAD_TICK_COUNT + 1, CURRENT_PROCESS, 0).result ==
        EXPECT_INVALID_ENUM_VALUE);
  /* The type is a 32-bit register: high bits of X1 are ignored. */
  const Info wide = get_info(env, INFO_IS_APPLICATION, CURRENT_PROCESS, 0);
  CHECK(wide.result == HLE_RESULT_SUCCESS);
  CPU_Register_File *r = main_regs(env);
  r->x[1] = ((uint64_t)1 << 32) | INFO_IS_APPLICATION;
  r->x[2] = CURRENT_PROCESS;
  r->x[3] = 0;
  hle_on_svc(env->emu.main_thread.cpu_state, SVC_GET_INFO, &env->emu.hle);
  CHECK(r->x[0] == HLE_RESULT_SUCCESS && r->x[1] == 1);
}

int main(void) {
  Fixture_Buffer nca_image = build_program_nca();
  const Byte_Source nca = byte_source_from_memory(nca_image.bytes, nca_image.size);
  Test_Env *env = &g_env;
  CHECK_OK(emulator_create(&env->emu));
  env->emu.deterministic_time = true;
  env->nca = &nca;

  test_process_values(env);
  test_entropy(env);
  test_rejections(env);

  emulator_unload_program(&env->emu);
  emulator_destroy(&env->emu);
  fixture_buffer_free(&nca_image);
  printf("[" CHECK_NAME "] all checks passed\n");
  return 0;
}
