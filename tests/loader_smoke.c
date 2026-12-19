/**
 * Loader integration path: the §12 bootstrap's first two steps, driven
 * end to end over a synthesized PROGRAM NCA -
 *
 *   nca_open -> nca_probe_section -> exefs_open -> exefs_find(main.npdm)
 *            -> npdm_parse,
 *   nca_open -> nca_probe_section -> exefs_open -> exefs_entry_source(main)
 *            -> nso_open -> nso_read_segment,
 *   nca_open -> nca_probe_section -> romfs_open -> romfs_find_file, and
 *   emulator_load_program over the same NCA: the whole of §12 steps 1-4
 *   ending in an armed main-thread register file, and
 *   emulator_load_program over a homebrew NRO whose .text is real A64:
 *   on an executing backend it runs to its first SVC.
 *
 * Each parser has its own unit test; this proves the seams between them
 * (section slices feeding the next parser, arena sharing, error codes
 * surviving the composition).
 */
#define CHECK_NAME "loader_smoke"
#include "check.h"

#include "common/arena.h"
#include "common/layout.h"
#include "emulator.h"
#include "gpu/framebuffer.h"
#include "hle/kernel/ipc.h"
#include "hle/kernel/svc_memory.h"
#include "hle/loader/exefs.h"
#include "hle/loader/nca_parse.h"
#include "hle/loader/npdm.h"
#include "hle/loader/nro.h"
#include "hle/loader/nso.h"
#include "hle/loader/romfs.h"
#include "hle/services/sm/sm.h"
#include "ipc_fixtures.h"
#include "loader_fixtures.h"

#include <string.h>

#define ARENA_BYTES (1024 * 1024)
#define PROGRAM_ID 0x0100000000042000ull

static const uint32_t k_caps[] = {0x7u | (44u << 4) | (28u << 10) | (0u << 16) | (2u << 24),
                                  0xFu | (0xFFu << 5)};
static uint8_t k_rtld_text[0x200];
static uint8_t k_main_text[0x1000 + 40];
static const char k_main_data[] = "main-data-segment";
static const char k_texture[] = "texture-bytes";

/* The homebrew NRO: .text at 0 (one page), .rodata at
 * 0x1000, .data at 0x2000 (16 bytes) + 0x100 of .bss. Encodings from
 * llvm-mc, cross-checked by hand for B, ADR and SVC. The first word
 * branches over the header (bytes 0x10..0x80 are the NRO header). */
#define NRO_RODATA_OFFSET 0x1000u
#define NRO_DATA_OFFSET 0x2000u
#define NRO_BSS_BYTES 0x100u
#define NRO_SVC_QUERY_MEMORY 0x06u
#define NRO_RODATA_VALUE 0x1111222233334444ull
#define NRO_DATA_VALUE 0x0101010101010101ull
typedef struct NRO_Insn {
  uint32_t offset;
  uint32_t word;
} NRO_Insn;
static const NRO_Insn k_nro_program[] = {
    {0x00, 0x14000020u}, /* b #0x80 */
    {0x80, 0xAA0003F3u}, /* mov x19, x0 */
    {0x84, 0xAA0103F4u}, /* mov x20, x1 */
    {0x88, 0x10007BC2u}, /* adr x2, .rodata */
    {0x8C, 0xF9400043u}, /* ldr x3, [x2] */
    {0x90, 0x1000FB84u}, /* adr x4, .data */
    {0x94, 0xF9400085u}, /* ldr x5, [x4] */
    {0x98, 0x8B050066u}, /* add x6, x3, x5 */
    {0x9C, 0xF9000486u}, /* str x6, [x4, #8]  (.data) */
    {0xA0, 0xF9000886u}, /* str x6, [x4, #16] (.bss) */
    {0xA4, 0xF9400C87u}, /* ldr x7, [x4, #24] (.bss, zero) */
    {0xA8, 0x91008080u}, /* add x0, x4, #32   (MemoryInfo out, .bss) */
    {0xAC, 0x10FFFAA2u}, /* adr x2, .text */
    {0xB0, 0xD40000C1u}, /* svc #0x6 (QueryMemory) */
    {0xB4, 0x14000000u}, /* b . */
};
#define NRO_SVC_OFFSET 0xB0u

/* Threads, end to end (v3.49): the main thread creates two workers at
 * priorities below its own (60 on core 0, then 50 on core -2, the
 * process default), starts both, sleeps 1 ms, then closes both handles
 * and exits. Each worker appends its argument, its GetThreadId(pseudo-
 * handle) and its GetCurrentProcessorNumber to a log in .data, then
 * exits. Encodings from llvm-mc, every one cross-checked with Keystone. */
#define THREADS_LOG_COUNT 0x00u  /* u32: workers that ran */
#define THREADS_LOG_ARG 0x08u    /* u64[2]: their arguments, in run order */
#define THREADS_LOG_ID 0x18u     /* u64[2]: their thread ids */
#define THREADS_LOG_CORE 0x28u   /* u8[2]:  their cores */
#define THREADS_LOG_RC_A 0x30u   /* u32: CreateThread results */
#define THREADS_LOG_RC_B 0x34u
#define THREADS_LOG_SEEN 0x38u   /* u32: count main saw after its sleep */
#define THREADS_LOG_CLOSE 0x3Cu  /* u32: the second CloseHandle's result */
#define THREADS_BSS_BYTES 0x200u /* the log, then two 0x80-byte stacks */
static const NRO_Insn k_threads_program[] = {
    {0x000, 0x14000020u}, /* b main */
    {0x080, 0x1000FC13u}, /* main: adr x19, data */
    {0x084, 0x10000401u}, /* adr x1, worker */
    {0x088, 0xD2800022u}, /* mov x2, #1 */
    {0x08C, 0x91040263u}, /* add x3, x19, #0x100 */
    {0x090, 0x52800784u}, /* mov w4, #60 */
    {0x094, 0x52800005u}, /* mov w5, #0 */
    {0x098, 0xD4000101u}, /* svc #0x8 (CreateThread) */
    {0x09C, 0xB9003260u}, /* str w0, [x19, #0x30] */
    {0x0A0, 0x2A0103F5u}, /* mov w21, w1 */
    {0x0A4, 0x10000301u}, /* adr x1, worker */
    {0x0A8, 0xD2800042u}, /* mov x2, #2 */
    {0x0AC, 0x91060263u}, /* add x3, x19, #0x180 */
    {0x0B0, 0x52800644u}, /* mov w4, #50 */
    {0x0B4, 0x12800025u}, /* mov w5, #-2 */
    {0x0B8, 0xD4000101u}, /* svc #0x8 (CreateThread) */
    {0x0BC, 0xB9003660u}, /* str w0, [x19, #0x34] */
    {0x0C0, 0x2A0103F6u}, /* mov w22, w1 */
    {0x0C4, 0x2A1503E0u}, /* mov w0, w21 */
    {0x0C8, 0xD4000121u}, /* svc #0x9 (StartThread) */
    {0x0CC, 0x2A1603E0u}, /* mov w0, w22 */
    {0x0D0, 0xD4000121u}, /* svc #0x9 (StartThread) */
    {0x0D4, 0xD2884800u}, /* movz x0, #0x4240 */
    {0x0D8, 0xF2A001E0u}, /* movk x0, #0xf, lsl #16  (1 ms) */
    {0x0DC, 0xD4000161u}, /* svc #0xb (SleepThread) */
    {0x0E0, 0xB9400262u}, /* ldr w2, [x19] */
    {0x0E4, 0xB9003A62u}, /* str w2, [x19, #0x38] */
    {0x0E8, 0x2A1503E0u}, /* mov w0, w21 */
    {0x0EC, 0xD40002C1u}, /* svc #0x16 (CloseHandle) */
    {0x0F0, 0x2A1603E0u}, /* mov w0, w22 */
    {0x0F4, 0xD40002C1u}, /* svc #0x16 (CloseHandle) */
    {0x0F8, 0xB9003E60u}, /* str w0, [x19, #0x3c] */
    {0x0FC, 0xD4000141u}, /* svc #0xa (ExitThread) */
    {0x100, 0x14000000u}, /* b . */
    {0x104, 0xAA0003F4u}, /* worker: mov x20, x0 */
    {0x108, 0x1000F7D3u}, /* adr x19, data */
    {0x10C, 0xB9400262u}, /* ldr w2, [x19] */
    {0x110, 0x11000443u}, /* add w3, w2, #1 */
    {0x114, 0xB9000263u}, /* str w3, [x19] */
    {0x118, 0x91002264u}, /* add x4, x19, #8 */
    {0x11C, 0xF8227894u}, /* str x20, [x4, x2, lsl #3] */
    {0x120, 0x52900001u}, /* movz w1, #0x8000 */
    {0x124, 0x72BFFFE1u}, /* movk w1, #0xffff, lsl #16 */
    {0x128, 0xD40004A1u}, /* svc #0x25 (GetThreadId) */
    {0x12C, 0x91006264u}, /* add x4, x19, #0x18 */
    {0x130, 0xF8227881u}, /* str x1, [x4, x2, lsl #3] */
    {0x134, 0xD4000201u}, /* svc #0x10 (GetCurrentProcessorNumber) */
    {0x138, 0x9100A264u}, /* add x4, x19, #0x28 */
    {0x13C, 0x38226880u}, /* strb w0, [x4, x2] */
    {0x140, 0xD4000141u}, /* svc #0xa (ExitThread) */
    {0x144, 0x14000000u}, /* b . */
};
#define THREADS_DATA_OFFSET 0x2000u /* `data` above */

static void put_word(uint8_t *at, uint32_t word) {
  at[0] = (uint8_t)word;
  at[1] = (uint8_t)(word >> 8);
  at[2] = (uint8_t)(word >> 16);
  at[3] = (uint8_t)(word >> 24);
}

/* emulator_load_program sniffs the NRO0 magic and runs the homebrew
 * path; on the interpreter the program runs to its SVC. */
/* Slices run at one fixed host time until the pacer reports IDLE; how
 * many it took (capped). */
static uint32_t slices_until_idle(Emulator *emu, uint64_t host_now_ns, uint32_t cap) {
  for (uint32_t n = 1; n <= cap; n++) {
    const Scheduler_Slice slice = emulator_run_slice(emu, 4, host_now_ns);
    if (slice.kind == SCHEDULER_SLICE_IDLE) return n;
    CHECK(slice.kind == SCHEDULER_SLICE_RUNNING);
  }
  return cap + 1;
}

/* §6 pause/resume under real pacing: after a long pause the scheduler
 * does not race to catch up the paused wall time - the pacing origin
 * restarts at resume, so it idles again within one frame's lead. */
static void test_pause_resume_pacing(const Byte_Source *source) {
  Emulator emu;
  CHECK_OK(emulator_create(&emu));
  CHECK(!emu.deterministic_time && !emu.paused);
  CHECK_OK(emulator_load_program(&emu, source, 0));
  const uint64_t ns_per_s = 1000000000u;
  const uint32_t frame_slices = 8; /* > one 1/60 s lead in 4 ms slices */
  CHECK(slices_until_idle(&emu, 0, frame_slices) <= frame_slices);
  emulator_pause(&emu);
  CHECK(emulator_run_slice(&emu, 4, 10 * ns_per_s).kind == SCHEDULER_SLICE_IDLE);
  emulator_resume(&emu);
  CHECK(slices_until_idle(&emu, 10 * ns_per_s, frame_slices) <= frame_slices);
  /* Resume without a pause is a no-op: the origin stays, so later wall
   * time is still owed. */
  emulator_resume(&emu);
  CHECK(slices_until_idle(&emu, 10 * ns_per_s + ns_per_s / 10, 2 * frame_slices) > frame_slices);
  emulator_destroy(&emu);
}

static void test_nro_end_to_end(void) {
  static uint8_t text[0x100];
  memset(text, 0, sizeof(text));
  for (size_t i = 0; i < sizeof(k_nro_program) / sizeof(k_nro_program[0]); i++) {
    put_word(text + k_nro_program[i].offset, k_nro_program[i].word);
  }
  uint8_t rodata[8];
  uint8_t data[16];
  memset(data, 0, sizeof(data));
  for (int i = 0; i < 8; i++) {
    rodata[i] = (uint8_t)(NRO_RODATA_VALUE >> (8 * i));
    data[i] = (uint8_t)(NRO_DATA_VALUE >> (8 * i));
  }
  Fixture_NRO_Params p;
  memset(&p, 0, sizeof(p));
  p.text = (Fixture_NRO_Segment){text, sizeof(text), 0};
  p.rodata = (Fixture_NRO_Segment){rodata, sizeof(rodata), NRO_RODATA_OFFSET};
  p.data = (Fixture_NRO_Segment){data, sizeof(data), NRO_DATA_OFFSET};
  p.bss_size = NRO_BSS_BYTES;
  p.with_assets = true; /* a real .nro carries ASET; it must not matter */
  p.nacp = (const uint8_t *)"nacp";
  p.nacp_size = 4;
  Fixture_Buffer image;
  fixture_build_nro(&p, &image);
  const Byte_Source source = byte_source_from_memory(image.bytes, image.size);

  Emulator emu;
  CHECK_OK(emulator_create(&emu));
  emu.deterministic_time = true;
  CHECK_OK(emulator_load_program(&emu, &source, 0));
  /* The main thread is the scheduler's, on the homebrew npdm's cores. */
  CHECK(emu.scheduler.thread_count == 1 && emu.scheduler.threads[0] == &emu.main_thread);
  CHECK(emu.main_thread.run_state == THREAD_RUNNABLE && emu.main_thread.cpu_state == emu.cpu_state);
  CHECK(emu.main_thread.priority == NPDM_HOMEBREW_MAIN_THREAD_PRIORITY);
  CHECK(emu.scheduler.config.core_mask == 0x7 && emu.scheduler.config.deterministic);
  CHECK(emu.hle.scheduler == &emu.scheduler);
  CHECK(emu.program_loaded);
  CHECK(emu.process.module_count == 1);
  CHECK(strcmp(emu.process.modules[0].name, EXEFS_FILE_MAIN) == 0);
  CHECK(strcmp(emu.process.npdm.name, NPDM_HOMEBREW_NAME) == 0);
  const uint64_t base = ADDRESS_SPACE_39_START;
  CHECK(emu.process.entry_point == base);
  const CPU_Backend *cpu = emu.cpu_backend;
  const CPU_Register_File *regs = cpu->get_register_file(emu.cpu_state);
  CHECK(regs->pc == base && regs->x[0] == 0 && regs->x[1] == PROCESS_MAIN_THREAD_HANDLE);

  /* One slice through the scheduler: the program reaches its SVC, then
   * spins on `b .` until the slice ends. */
  const Scheduler_Slice slice = emulator_run_slice(&emu, 4, 0);
  CHECK(slice.kind == SCHEDULER_SLICE_RUNNING);
  CHECK(emu.scheduler.vt == 4 * VT_QUANTUM_CYCLES);
  if (strcmp(cpu->name, "interpreter") == 0) {
    CHECK(emu.hle.svc_call_count == 1);
    regs = cpu->get_register_file(emu.cpu_state);
    CHECK(regs->pc == base + NRO_SVC_OFFSET + 4);
    CHECK(regs->x[19] == 0);                          /* entry X0 */
    CHECK(regs->x[20] == PROCESS_MAIN_THREAD_HANDLE); /* entry X1 */
    CHECK(regs->x[7] == 0);                           /* .bss read as zero */
    CHECK(regs->x[0] == HLE_RESULT_SUCCESS);
    const uint64_t sum = NRO_RODATA_VALUE + NRO_DATA_VALUE;
    const uint64_t data_gva = base + NRO_DATA_OFFSET;
    uint64_t value = 0;
    CHECK_OK(vmm_read_block(emu.vmm, data_gva, &value, sizeof(value)));
    CHECK(value == NRO_DATA_VALUE);
    CHECK_OK(vmm_read_block(emu.vmm, data_gva + 8, &value, sizeof(value)));
    CHECK(value == sum);
    CHECK_OK(vmm_read_block(emu.vmm, data_gva + 16, &value, sizeof(value)));
    CHECK(value == sum);
    /* QueryMemory on .text: one RX page at the image base. */
    HLE_Memory_Info info;
    CHECK_OK(vmm_read_block(emu.vmm, data_gva + 32, &info, sizeof(info)));
    CHECK(info.addr == base && info.size == VMM_PAGE_SIZE && info.perm == VMM_PERM_RX);
  }
  /* §6 host pause: nothing runs, the driver is told to wait forever; a
   * stop still wins once the program is gone (below). */
  emulator_pause(&emu);
  emulator_pause(&emu); /* idempotent */
  {
    const uint64_t vt_before = emu.scheduler.vt;
    const Scheduler_Slice paused = emulator_run_slice(&emu, 4, 0);
    CHECK(paused.kind == SCHEDULER_SLICE_IDLE && paused.timeout_ms == SCHEDULER_SLICE_WAIT_FOREVER);
    CHECK(emu.scheduler.vt == vt_before);
  }
  emulator_resume(&emu);
  CHECK(!emu.paused);
  CHECK(emulator_run_slice(&emu, 4, 0).kind == SCHEDULER_SLICE_RUNNING);
  /* .text is not writable by the guest. */
  VMM_Region_Info region;
  CHECK_OK(vmm_query(emu.vmm, base, &region));
  CHECK(region.is_mapped && region.perms == VMM_PERM_RX);
  emulator_unload_program(&emu);
  CHECK(emu.pages.used_bytes == 0);

  /* A corrupt NRO (bad version) fails cleanly; nothing stays mapped. */
  image.bytes[0x14] = 1;
  CHECK_CODE(emulator_load_program(&emu, &source, 0), RESULT_INVALID_ARGUMENT);
  CHECK(!emu.program_loaded);
  CHECK_OK(vmm_query(emu.vmm, base, &region));
  CHECK(!region.is_mapped);
  emulator_destroy(&emu);
  image.bytes[0x14] = 0; /* valid again, for a fresh Emulator (one at a time) */
  test_pause_resume_pacing(&source);
  fixture_buffer_free(&image);
}

static uint64_t read_u64(Emulator *emu, uint64_t gva) {
  uint64_t value = 0;
  CHECK_OK(vmm_read_block(emu->vmm, gva, &value, sizeof(value)));
  return value;
}

static uint32_t read_u32(Emulator *emu, uint64_t gva) {
  uint32_t value = 0;
  CHECK_OK(vmm_read_block(emu->vmm, gva, &value, sizeof(value)));
  return value;
}

static void test_threads_end_to_end(void) {
  static uint8_t text[0x1000];
  memset(text, 0, sizeof(text));
  for (size_t i = 0; i < sizeof(k_threads_program) / sizeof(k_threads_program[0]); i++) {
    put_word(text + k_threads_program[i].offset, k_threads_program[i].word);
  }
  static const uint8_t rodata[8] = {0};
  uint8_t data[16];
  memset(data, 0, sizeof(data));
  Fixture_NRO_Params p;
  memset(&p, 0, sizeof(p));
  p.text = (Fixture_NRO_Segment){text, sizeof(text), 0};
  p.rodata = (Fixture_NRO_Segment){rodata, sizeof(rodata), NRO_RODATA_OFFSET};
  p.data = (Fixture_NRO_Segment){data, sizeof(data), THREADS_DATA_OFFSET};
  p.bss_size = THREADS_BSS_BYTES;
  Fixture_Buffer image;
  fixture_build_nro(&p, &image);
  const Byte_Source source = byte_source_from_memory(image.bytes, image.size);

  Emulator emu;
  CHECK_OK(emulator_create(&emu));
  emu.deterministic_time = true;
  CHECK_OK(emulator_load_program(&emu, &source, 0));
  Scheduler_Slice slice;
  uint32_t slices = 0;
  do {
    slice = emulator_run_slice(&emu, 4, 0);
    slices++;
  } while (slice.kind != SCHEDULER_SLICE_STOPPED && slices < 16);

  const CPU_Backend *cpu = emu.cpu_backend;
  if (strcmp(cpu->name, "interpreter") == 0) {
    /* Everyone exited: the workers ran, then main woke and finished. */
    CHECK(slice.kind == SCHEDULER_SLICE_STOPPED);
    CHECK(slice.stop_reason == SCHEDULER_STOP_ALL_EXITED);
    const uint64_t log = ADDRESS_SPACE_39_START + THREADS_DATA_OFFSET;
    CHECK(read_u32(&emu, log + THREADS_LOG_RC_A) == HLE_RESULT_SUCCESS);
    CHECK(read_u32(&emu, log + THREADS_LOG_RC_B) == HLE_RESULT_SUCCESS);
    CHECK(read_u32(&emu, log + THREADS_LOG_COUNT) == 2);
    CHECK(read_u32(&emu, log + THREADS_LOG_SEEN) == 2);
    /* Priority order: the 50 worker (argument 2, the third thread) ran
     * before the 60 one (argument 1, the second), both on core 0. */
    CHECK(read_u64(&emu, log + THREADS_LOG_ARG) == 2);
    CHECK(read_u64(&emu, log + THREADS_LOG_ARG + 8) == 1);
    CHECK(read_u64(&emu, log + THREADS_LOG_ID) == THREAD_ID_FIRST + 2);
    CHECK(read_u64(&emu, log + THREADS_LOG_ID + 8) == THREAD_ID_FIRST + 1);
    uint8_t cores[2] = {0xFF, 0xFF};
    CHECK_OK(vmm_read_block(emu.vmm, log + THREADS_LOG_CORE, cores, sizeof(cores)));
    CHECK(cores[0] == 0 && cores[1] == 0);
    CHECK(read_u32(&emu, log + THREADS_LOG_CLOSE) == HLE_RESULT_SUCCESS);
    /* Every worker was reclaimed by the closes; main stays adopted. */
    uint32_t pooled = 0;
    for (uint32_t i = 0; i < THREAD_POOL_CAPACITY; i++) pooled += emu.threads.slots[i].thread ? 1u : 0u;
    CHECK(pooled == 1 && emu.hle.handles.count == 1);
  }
  emulator_unload_program(&emu);
  CHECK(emu.pages.used_bytes == 0);
  emulator_destroy(&emu);
  fixture_buffer_free(&image);
}

/* Sync end to end (DESIGN.md §12, v3.50): two equal-priority workers on
 * core 0 each add 1 to a shared counter 50 times under a libnx-style mutex
 * (LDAXR/STXR fast path, ArbitrateLock/ArbitrateUnlock slow path). Each
 * yields inside its critical section, so the other always finds the lock
 * held and takes the slow path. Main joins them with
 * WaitSynchronization, then signals a consumer on core 1 blocked on a
 * condition variable. Encodings from llvm-mc, every word cross-checked with Keystone.
 * The data page:                                                          */
#define SYNC_COUNTER_MUTEX 0x00u /* u32: the workers' mutex word */
#define SYNC_COUNTER 0x04u       /* u32: the shared counter */
#define SYNC_CV_MUTEX 0x08u      /* u32: the condition variable's mutex */
#define SYNC_CV_KEY 0x0Cu        /* u32: the condition variable key */
#define SYNC_FLAG 0x10u          /* u32: set by main under the mutex */
#define SYNC_SEEN 0x14u          /* u32: the flag as the consumer saw it */
#define SYNC_JOIN_A 0x24u        /* u32: WaitSynchronization results */
#define SYNC_JOIN_B 0x28u
#define SYNC_JOIN_C 0x2Cu
#define SYNC_SLOW_PATH 0x34u     /* u32: ArbitrateLock calls made */
#define SYNC_BSS_BYTES 0x200u    /* the log, then three 0x40-byte stacks */
#define SYNC_ITERATIONS 50u
static const NRO_Insn k_sync_program[] = {
    {0x000, 0x14000020u}, /* start: b main */
    {0x080, 0x1000FC13u}, /* main: adr x19, data */
    {0x084, 0x1000FBF4u}, /* adr x20, data */
    {0x088, 0x10000741u}, /* adr x1, worker */
    {0x08C, 0xD2800002u}, /* mov x2, #0 */
    {0x090, 0x91060263u}, /* add x3, x19, #0x180 */
    {0x094, 0x52800584u}, /* mov w4, #44 */
    {0x098, 0x52800005u}, /* mov w5, #0 */
    {0x09C, 0xD4000101u}, /* svc #0x8 */
    {0x0A0, 0xB9001A61u}, /* str w1, [x19, #0x18] */
    {0x0A4, 0x10000661u}, /* adr x1, worker */
    {0x0A8, 0xD2800022u}, /* mov x2, #1 */
    {0x0AC, 0x91070263u}, /* add x3, x19, #0x1c0 */
    {0x0B0, 0x52800584u}, /* mov w4, #44 */
    {0x0B4, 0x52800005u}, /* mov w5, #0 */
    {0x0B8, 0xD4000101u}, /* svc #0x8 */
    {0x0BC, 0xB9001E61u}, /* str w1, [x19, #0x1c] */
    {0x0C0, 0xB9401A60u}, /* ldr w0, [x19, #0x18] */
    {0x0C4, 0xD4000121u}, /* svc #0x9 */
    {0x0C8, 0xB9401E60u}, /* ldr w0, [x19, #0x1c] */
    {0x0CC, 0xD4000121u}, /* svc #0x9 */
    {0x0D0, 0x91006261u}, /* add x1, x19, #0x18 */
    {0x0D4, 0x52800022u}, /* mov w2, #1 */
    {0x0D8, 0x92800003u}, /* mov x3, #-1 */
    {0x0DC, 0xD4000301u}, /* svc #0x18 */
    {0x0E0, 0xB9002660u}, /* str w0, [x19, #0x24] */
    {0x0E4, 0x91007261u}, /* add x1, x19, #0x1c */
    {0x0E8, 0x52800022u}, /* mov w2, #1 */
    {0x0EC, 0x92800003u}, /* mov x3, #-1 */
    {0x0F0, 0xD4000301u}, /* svc #0x18 */
    {0x0F4, 0xB9002A60u}, /* str w0, [x19, #0x28] */
    {0x0F8, 0x10000621u}, /* adr x1, consumer */
    {0x0FC, 0xD2800042u}, /* mov x2, #2 */
    {0x100, 0x91080263u}, /* add x3, x19, #0x200 */
    {0x104, 0x52800584u}, /* mov w4, #44 */
    {0x108, 0x52800025u}, /* mov w5, #1 */
    {0x10C, 0xD4000101u}, /* svc #0x8 */
    {0x110, 0xB9002261u}, /* str w1, [x19, #0x20] */
    {0x114, 0xB9402260u}, /* ldr w0, [x19, #0x20] */
    {0x118, 0xD4000121u}, /* svc #0x9 */
    {0x11C, 0xD2884800u}, /* movz x0, #0x4240 */
    {0x120, 0xF2A001E0u}, /* movk x0, #0xf, lsl #16 */
    {0x124, 0xD4000161u}, /* svc #0xb */
    {0x128, 0x91002260u}, /* add x0, x19, #8 */
    {0x12C, 0x52900001u}, /* mov w1, #0x8000 */
    {0x130, 0x94000036u}, /* bl lock */
    {0x134, 0x52800023u}, /* mov w3, #1 */
    {0x138, 0xB9001263u}, /* str w3, [x19, #0x10] */
    {0x13C, 0x91003260u}, /* add x0, x19, #0xc */
    {0x140, 0x52800021u}, /* mov w1, #1 */
    {0x144, 0xD40003A1u}, /* svc #0x1d */
    {0x148, 0x91002260u}, /* add x0, x19, #8 */
    {0x14C, 0x52900001u}, /* mov w1, #0x8000 */
    {0x150, 0x94000046u}, /* bl unlock */
    {0x154, 0x91008261u}, /* add x1, x19, #0x20 */
    {0x158, 0x52800022u}, /* mov w2, #1 */
    {0x15C, 0x92800003u}, /* mov x3, #-1 */
    {0x160, 0xD4000301u}, /* svc #0x18 */
    {0x164, 0xB9002E60u}, /* str w0, [x19, #0x2c] */
    {0x168, 0xD4000141u}, /* svc #0xa */
    {0x16C, 0x14000000u}, /* b . */
    {0x170, 0x1000F494u}, /* worker: adr x20, data */
    {0x174, 0x91006296u}, /* add x22, x20, #0x18 */
    {0x178, 0xB8607AD6u}, /* ldr w22, [x22, x0, lsl #2] */
    {0x17C, 0xD2800655u}, /* mov x21, #50 */
    {0x180, 0xAA1403E0u}, /* w_loop: mov x0, x20 */
    {0x184, 0x2A1603E1u}, /* mov w1, w22 */
    {0x188, 0x94000020u}, /* bl lock */
    {0x18C, 0xB9400697u}, /* ldr w23, [x20, #4] */
    {0x190, 0xD2800000u}, /* mov x0, #0 */
    {0x194, 0xD4000161u}, /* svc #0xb */
    {0x198, 0x110006F7u}, /* add w23, w23, #1 */
    {0x19C, 0xB9000697u}, /* str w23, [x20, #4] */
    {0x1A0, 0xAA1403E0u}, /* mov x0, x20 */
    {0x1A4, 0x2A1603E1u}, /* mov w1, w22 */
    {0x1A8, 0x94000030u}, /* bl unlock */
    {0x1AC, 0xF10006B5u}, /* subs x21, x21, #1 */
    {0x1B0, 0x54FFFE81u}, /* b.ne w_loop */
    {0x1B4, 0xD4000141u}, /* svc #0xa */
    {0x1B8, 0x14000000u}, /* b . */
    {0x1BC, 0x1000F234u}, /* consumer: adr x20, data */
    {0x1C0, 0xB9402296u}, /* ldr w22, [x20, #0x20] */
    {0x1C4, 0x91002280u}, /* add x0, x20, #8 */
    {0x1C8, 0x2A1603E1u}, /* mov w1, w22 */
    {0x1CC, 0x9400000Fu}, /* bl lock */
    {0x1D0, 0xB9401283u}, /* c_loop: ldr w3, [x20, #0x10] */
    {0x1D4, 0x350000E3u}, /* cbnz w3, c_done */
    {0x1D8, 0x91002280u}, /* add x0, x20, #8 */
    {0x1DC, 0x91003281u}, /* add x1, x20, #0xc */
    {0x1E0, 0x2A1603E2u}, /* mov w2, w22 */
    {0x1E4, 0x92800003u}, /* mov x3, #-1 */
    {0x1E8, 0xD4000381u}, /* svc #0x1c */
    {0x1EC, 0x17FFFFF9u}, /* b c_loop */
    {0x1F0, 0xB9001683u}, /* c_done: str w3, [x20, #0x14] */
    {0x1F4, 0x91002280u}, /* add x0, x20, #8 */
    {0x1F8, 0x2A1603E1u}, /* mov w1, w22 */
    {0x1FC, 0x9400001Bu}, /* bl unlock */
    {0x200, 0xD4000141u}, /* svc #0xa */
    {0x204, 0x14000000u}, /* b . */
    {0x208, 0xAA0003E5u}, /* lock: mov x5, x0 */
    {0x20C, 0x885FFCA2u}, /* l_retry: ldaxr w2, [x5] */
    {0x210, 0x12017843u}, /* and w3, w2, #0xbfffffff */
    {0x214, 0x6B01007Fu}, /* cmp w3, w1 */
    {0x218, 0x540000A0u}, /* b.eq l_owned */
    {0x21C, 0x350000C2u}, /* cbnz w2, l_held */
    {0x220, 0x88037CA1u}, /* stxr w3, w1, [x5] */
    {0x224, 0x35FFFF43u}, /* cbnz w3, l_retry */
    {0x228, 0xD65F03C0u}, /* ret */
    {0x22C, 0xD5033F5Fu}, /* l_owned: clrex */
    {0x230, 0xD65F03C0u}, /* ret */
    {0x234, 0x32020044u}, /* l_held: orr w4, w2, #0x40000000 */
    {0x238, 0x88037CA4u}, /* stxr w3, w4, [x5] */
    {0x23C, 0x35FFFE83u}, /* cbnz w3, l_retry */
    {0x240, 0x12017840u}, /* and w0, w2, #0xbfffffff */
    {0x244, 0xAA0103E6u}, /* mov x6, x1 */
    {0x248, 0xAA0503E1u}, /* mov x1, x5 */
    {0x24C, 0x2A0603E2u}, /* mov w2, w6 */
    {0x250, 0xD4000341u}, /* svc #0x1a */
    {0x254, 0xAA0603E1u}, /* mov x1, x6 */
    {0x258, 0xB9403687u}, /* ldr w7, [x20, #0x34] */
    {0x25C, 0x110004E7u}, /* add w7, w7, #1 */
    {0x260, 0xB9003687u}, /* str w7, [x20, #0x34] */
    {0x264, 0x17FFFFEAu}, /* b l_retry */
    {0x268, 0xAA0003E5u}, /* unlock: mov x5, x0 */
    {0x26C, 0x885F7CA2u}, /* u_retry: ldxr w2, [x5] */
    {0x270, 0x37F00082u}, /* tbnz w2, #30, u_slow */
    {0x274, 0x8803FCBFu}, /* stlxr w3, wzr, [x5] */
    {0x278, 0x35FFFFA3u}, /* cbnz w3, u_retry */
    {0x27C, 0xD65F03C0u}, /* ret */
    {0x280, 0xD5033F5Fu}, /* u_slow: clrex */
    {0x284, 0xAA0503E0u}, /* mov x0, x5 */
    {0x288, 0xD4000361u}, /* svc #0x1b */
    {0x28C, 0xD65F03C0u}, /* ret */
};

static void test_sync_end_to_end(void) {
  static uint8_t text[0x1000];
  memset(text, 0, sizeof(text));
  for (size_t i = 0; i < sizeof(k_sync_program) / sizeof(k_sync_program[0]); i++) {
    put_word(text + k_sync_program[i].offset, k_sync_program[i].word);
  }
  static const uint8_t rodata[8] = {0};
  uint8_t data[16];
  memset(data, 0, sizeof(data));
  Fixture_NRO_Params p;
  memset(&p, 0, sizeof(p));
  p.text = (Fixture_NRO_Segment){text, sizeof(text), 0};
  p.rodata = (Fixture_NRO_Segment){rodata, sizeof(rodata), NRO_RODATA_OFFSET};
  p.data = (Fixture_NRO_Segment){data, sizeof(data), THREADS_DATA_OFFSET};
  p.bss_size = SYNC_BSS_BYTES;
  Fixture_Buffer image;
  fixture_build_nro(&p, &image);
  const Byte_Source source = byte_source_from_memory(image.bytes, image.size);

  Emulator emu;
  CHECK_OK(emulator_create(&emu));
  emu.deterministic_time = true;
  CHECK_OK(emulator_load_program(&emu, &source, 0));
  Scheduler_Slice slice;
  uint32_t slices = 0;
  do {
    slice = emulator_run_slice(&emu, 4, 0);
    slices++;
  } while (slice.kind != SCHEDULER_SLICE_STOPPED && slices < 1000);

  if (strcmp(emu.cpu_backend->name, "interpreter") == 0) {
    CHECK(slice.kind == SCHEDULER_SLICE_STOPPED);
    CHECK(slice.stop_reason == SCHEDULER_STOP_ALL_EXITED);
    const uint64_t log = ADDRESS_SPACE_39_START + THREADS_DATA_OFFSET;
    /* No increment was lost, and the slow path really ran. */
    CHECK(read_u32(&emu, log + SYNC_COUNTER) == 2 * SYNC_ITERATIONS);
    /* The yield hands the core over with the lock held, so every lock
     * after the very first one found it taken (deterministic time). */
    CHECK(read_u32(&emu, log + SYNC_SLOW_PATH) == 2 * SYNC_ITERATIONS - 1);
    CHECK(read_u32(&emu, log + SYNC_JOIN_A) == HLE_RESULT_SUCCESS);
    CHECK(read_u32(&emu, log + SYNC_JOIN_B) == HLE_RESULT_SUCCESS);
    CHECK(read_u32(&emu, log + SYNC_JOIN_C) == HLE_RESULT_SUCCESS);
    CHECK(read_u32(&emu, log + SYNC_SEEN) == 1);
    /* Everything was released: both mutexes free, the key back to 0. */
    CHECK(read_u32(&emu, log + SYNC_COUNTER_MUTEX) == 0);
    CHECK(read_u32(&emu, log + SYNC_CV_MUTEX) == 0);
    CHECK(read_u32(&emu, log + SYNC_CV_KEY) == 0);
  }
  emulator_unload_program(&emu);
  CHECK(emu.pages.used_bytes == 0);
  emulator_destroy(&emu);
  fixture_buffer_free(&image);
}

/* GetInfo end to end (DESIGN.md §12, v3.51): the queries libnx's startup
 * makes (virtmem's regions, the heap's memory sizes, entropy), issued by
 * real A64 code with the current-process pseudo-handle (MOVN-built
 * 0xFFFF8001) or handle 0. Each query n stores W0 at data + 16n and X1 at
 * data + 16n + 8. Encodings from llvm-mc, cross-checked with Keystone.  */
#define INFO_QUERY_STRIDE 16u
#define INFO_BSS_BYTES 0x100u
typedef struct Info_Query {
  uint32_t type;
  bool zero_handle;
} Info_Query;
static const Info_Query k_info_queries[] = {
    {2, false},  {3, false},  {4, false},  {5, false},  {6, false},  {7, false}, {11, true},
    {12, false}, {13, false}, {14, false}, {15, false}, {18, false}, {9, true},
};
enum {
  QUERY_ALIAS_ADDRESS,
  QUERY_ALIAS_SIZE,
  QUERY_HEAP_ADDRESS,
  QUERY_HEAP_SIZE,
  QUERY_TOTAL_MEMORY,
  QUERY_USED_MEMORY,
  QUERY_ENTROPY_0,
  QUERY_ASLR_ADDRESS,
  QUERY_ASLR_SIZE,
  QUERY_STACK_ADDRESS,
  QUERY_STACK_SIZE,
  QUERY_PROGRAM_ID,
  QUERY_RESOURCE_LIMIT, /* defined by Horizon, not answered yet */
  QUERY_COUNT
};
static const NRO_Insn k_info_program[] = {
    {0x000, 0x14000020u}, /* start: b main */
    {0x080, 0x1000FC13u}, /* main: adr x19, data */
    {0x084, 0x128FFFD4u}, /* mov w20, #-32767 */
    {0x088, 0x52800041u}, /* mov w1, #2 */
    {0x08C, 0x2A1403E2u}, /* mov w2, w20 */
    {0x090, 0xD2800003u}, /* mov x3, #0 */
    {0x094, 0xD4000521u}, /* svc #0x29 */
    {0x098, 0xB9000260u}, /* str w0, [x19, #0x0] */
    {0x09C, 0xF9000661u}, /* str x1, [x19, #0x8] */
    {0x0A0, 0x52800061u}, /* mov w1, #3 */
    {0x0A4, 0x2A1403E2u}, /* mov w2, w20 */
    {0x0A8, 0xD2800003u}, /* mov x3, #0 */
    {0x0AC, 0xD4000521u}, /* svc #0x29 */
    {0x0B0, 0xB9001260u}, /* str w0, [x19, #0x10] */
    {0x0B4, 0xF9000E61u}, /* str x1, [x19, #0x18] */
    {0x0B8, 0x52800081u}, /* mov w1, #4 */
    {0x0BC, 0x2A1403E2u}, /* mov w2, w20 */
    {0x0C0, 0xD2800003u}, /* mov x3, #0 */
    {0x0C4, 0xD4000521u}, /* svc #0x29 */
    {0x0C8, 0xB9002260u}, /* str w0, [x19, #0x20] */
    {0x0CC, 0xF9001661u}, /* str x1, [x19, #0x28] */
    {0x0D0, 0x528000A1u}, /* mov w1, #5 */
    {0x0D4, 0x2A1403E2u}, /* mov w2, w20 */
    {0x0D8, 0xD2800003u}, /* mov x3, #0 */
    {0x0DC, 0xD4000521u}, /* svc #0x29 */
    {0x0E0, 0xB9003260u}, /* str w0, [x19, #0x30] */
    {0x0E4, 0xF9001E61u}, /* str x1, [x19, #0x38] */
    {0x0E8, 0x528000C1u}, /* mov w1, #6 */
    {0x0EC, 0x2A1403E2u}, /* mov w2, w20 */
    {0x0F0, 0xD2800003u}, /* mov x3, #0 */
    {0x0F4, 0xD4000521u}, /* svc #0x29 */
    {0x0F8, 0xB9004260u}, /* str w0, [x19, #0x40] */
    {0x0FC, 0xF9002661u}, /* str x1, [x19, #0x48] */
    {0x100, 0x528000E1u}, /* mov w1, #7 */
    {0x104, 0x2A1403E2u}, /* mov w2, w20 */
    {0x108, 0xD2800003u}, /* mov x3, #0 */
    {0x10C, 0xD4000521u}, /* svc #0x29 */
    {0x110, 0xB9005260u}, /* str w0, [x19, #0x50] */
    {0x114, 0xF9002E61u}, /* str x1, [x19, #0x58] */
    {0x118, 0x52800161u}, /* mov w1, #11 */
    {0x11C, 0x52800002u}, /* mov w2, #0 */
    {0x120, 0xD2800003u}, /* mov x3, #0 */
    {0x124, 0xD4000521u}, /* svc #0x29 */
    {0x128, 0xB9006260u}, /* str w0, [x19, #0x60] */
    {0x12C, 0xF9003661u}, /* str x1, [x19, #0x68] */
    {0x130, 0x52800181u}, /* mov w1, #12 */
    {0x134, 0x2A1403E2u}, /* mov w2, w20 */
    {0x138, 0xD2800003u}, /* mov x3, #0 */
    {0x13C, 0xD4000521u}, /* svc #0x29 */
    {0x140, 0xB9007260u}, /* str w0, [x19, #0x70] */
    {0x144, 0xF9003E61u}, /* str x1, [x19, #0x78] */
    {0x148, 0x528001A1u}, /* mov w1, #13 */
    {0x14C, 0x2A1403E2u}, /* mov w2, w20 */
    {0x150, 0xD2800003u}, /* mov x3, #0 */
    {0x154, 0xD4000521u}, /* svc #0x29 */
    {0x158, 0xB9008260u}, /* str w0, [x19, #0x80] */
    {0x15C, 0xF9004661u}, /* str x1, [x19, #0x88] */
    {0x160, 0x528001C1u}, /* mov w1, #14 */
    {0x164, 0x2A1403E2u}, /* mov w2, w20 */
    {0x168, 0xD2800003u}, /* mov x3, #0 */
    {0x16C, 0xD4000521u}, /* svc #0x29 */
    {0x170, 0xB9009260u}, /* str w0, [x19, #0x90] */
    {0x174, 0xF9004E61u}, /* str x1, [x19, #0x98] */
    {0x178, 0x528001E1u}, /* mov w1, #15 */
    {0x17C, 0x2A1403E2u}, /* mov w2, w20 */
    {0x180, 0xD2800003u}, /* mov x3, #0 */
    {0x184, 0xD4000521u}, /* svc #0x29 */
    {0x188, 0xB900A260u}, /* str w0, [x19, #0xa0] */
    {0x18C, 0xF9005661u}, /* str x1, [x19, #0xa8] */
    {0x190, 0x52800241u}, /* mov w1, #18 */
    {0x194, 0x2A1403E2u}, /* mov w2, w20 */
    {0x198, 0xD2800003u}, /* mov x3, #0 */
    {0x19C, 0xD4000521u}, /* svc #0x29 */
    {0x1A0, 0xB900B260u}, /* str w0, [x19, #0xb0] */
    {0x1A4, 0xF9005E61u}, /* str x1, [x19, #0xb8] */
    {0x1A8, 0x52800121u}, /* mov w1, #9 */
    {0x1AC, 0x52800002u}, /* mov w2, #0 */
    {0x1B0, 0xD2800003u}, /* mov x3, #0 */
    {0x1B4, 0xD4000521u}, /* svc #0x29 */
    {0x1B8, 0xB900C260u}, /* str w0, [x19, #0xc0] */
    {0x1BC, 0xF9006661u}, /* str x1, [x19, #0xc8] */
    {0x1C0, 0xD4000141u}, /* svc #0xa */
    {0x1C4, 0x14000000u}, /* b . */
};

static void test_get_info_end_to_end(void) {
  CHECK(sizeof(k_info_queries) / sizeof(k_info_queries[0]) == QUERY_COUNT);
  static uint8_t text[0x1000];
  memset(text, 0, sizeof(text));
  for (size_t i = 0; i < sizeof(k_info_program) / sizeof(k_info_program[0]); i++) {
    put_word(text + k_info_program[i].offset, k_info_program[i].word);
  }
  static const uint8_t rodata[8] = {0};
  uint8_t data[16];
  memset(data, 0, sizeof(data));
  Fixture_NRO_Params p;
  memset(&p, 0, sizeof(p));
  p.text = (Fixture_NRO_Segment){text, sizeof(text), 0};
  p.rodata = (Fixture_NRO_Segment){rodata, sizeof(rodata), NRO_RODATA_OFFSET};
  p.data = (Fixture_NRO_Segment){data, sizeof(data), THREADS_DATA_OFFSET};
  p.bss_size = INFO_BSS_BYTES;
  Fixture_Buffer image;
  fixture_build_nro(&p, &image);
  const Byte_Source source = byte_source_from_memory(image.bytes, image.size);

  Emulator emu;
  CHECK_OK(emulator_create(&emu));
  emu.deterministic_time = true;
  CHECK_OK(emulator_load_program(&emu, &source, 0));
  Scheduler_Slice slice;
  uint32_t slices = 0;
  do {
    slice = emulator_run_slice(&emu, 4, 0);
    slices++;
  } while (slice.kind != SCHEDULER_SLICE_STOPPED && slices < 16);

  if (strcmp(emu.cpu_backend->name, "interpreter") == 0) {
    CHECK(slice.stop_reason == SCHEDULER_STOP_ALL_EXITED);
    const uint64_t log = ADDRESS_SPACE_39_START + THREADS_DATA_OFFSET;
    uint32_t results[QUERY_COUNT];
    uint64_t values[QUERY_COUNT];
    for (uint32_t i = 0; i < QUERY_COUNT; i++) {
      results[i] = read_u32(&emu, log + i * INFO_QUERY_STRIDE);
      values[i] = read_u64(&emu, log + i * INFO_QUERY_STRIDE + 8);
      if (i != QUERY_RESOURCE_LIMIT) CHECK(results[i] == HLE_RESULT_SUCCESS);
    }
    CHECK(results[QUERY_RESOURCE_LIMIT] == HLE_RESULT_NOT_IMPLEMENTED);
    /* The layout: code at the start of the space (no ASLR), then alias,
     * heap and stack back to back (address_space.h). */
    CHECK(values[QUERY_ASLR_ADDRESS] == ADDRESS_SPACE_39_START);
    CHECK(values[QUERY_ASLR_SIZE] == ADDRESS_SPACE_39_END - ADDRESS_SPACE_39_START);
    CHECK(values[QUERY_ALIAS_ADDRESS] > ADDRESS_SPACE_39_START);
    CHECK(values[QUERY_ALIAS_SIZE] == ADDRESS_SPACE_39_ALIAS_SIZE);
    CHECK(values[QUERY_HEAP_ADDRESS] == values[QUERY_ALIAS_ADDRESS] + ADDRESS_SPACE_39_ALIAS_SIZE);
    CHECK(values[QUERY_HEAP_SIZE] == ADDRESS_SPACE_39_HEAP_SIZE);
    CHECK(values[QUERY_STACK_ADDRESS] == values[QUERY_HEAP_ADDRESS] + ADDRESS_SPACE_39_HEAP_SIZE);
    CHECK(values[QUERY_STACK_SIZE] == ADDRESS_SPACE_39_STACK_SIZE);
    /* libnx sizes its heap from these two. */
    CHECK(values[QUERY_TOTAL_MEMORY] == LAYOUT_GUEST_RAM_APPLICATION_POOL_SIZE);
    CHECK(values[QUERY_USED_MEMORY] > 0 && values[QUERY_USED_MEMORY] < values[QUERY_TOTAL_MEMORY]);
    CHECK(values[QUERY_ENTROPY_0] != 0);
    /* The homebrew default npdm carries no program id. */
    CHECK(values[QUERY_PROGRAM_ID] == 0);
  }
  emulator_unload_program(&emu);
  CHECK(emu.pages.used_bytes == 0);
  emulator_destroy(&emu);
  fixture_buffer_free(&image);
}


/* IPC end to end (DESIGN.md §12, v3.52 and v3.53): libnx's way of
 * reaching a service, from real A64 code. ConnectToNamedPort("sm:"),
 * RegisterClient (with a pid), GetServiceHandle("test-ipc"), then a
 * request whose A buffer the service copies into its B buffer. Then
 * (v3.53) ConvertCurrentObjectToDomain, the same echo through object 1,
 * OpenSub, whose object id the program patches into a call to the sub
 * object and into a domain Close of it, and QueryPointerBufferSize.
 * CloseHandle on both sessions last.
 * The requests are prebuilt in .rodata (libnx's bytes for the sm: ones,
 * hipc.h's layout for the echo); `copy` moves 0x40 bytes of one into the
 * TLS command buffer. The log in .data holds each SVC's W0, the echo's
 * CMIF result and its one data word. Encodings from llvm-mc,
 * cross-checked with Keystone. */
#define IPC_TEMPLATE_BYTES 0x40u
#define IPC_REGISTER_AT 0x00u
#define IPC_GET_SERVICE_AT 0x40u
#define IPC_ECHO_AT 0x80u
#define IPC_PORT_NAME_AT 0xC0u
#define IPC_SOURCE_AT 0x100u
#define IPC_SOURCE_BYTES 0x20u
#define IPC_CONVERT_AT 0x140u
#define IPC_DOMAIN_ECHO_AT 0x180u
#define IPC_OPEN_SUB_AT 0x1C0u
#define IPC_SUB_CALL_AT 0x200u
#define IPC_SUB_CLOSE_AT 0x240u
#define IPC_QUERY_AT 0x280u
#define IPC_RODATA_BYTES 0x300u
#define IPC_LOG_BYTES 0x70u
#define IPC_DEST_AT 0x80u        /* in .bss, after the log */
#define IPC_DOMAIN_DEST_AT 0xC0u /* the domain echo's B buffer */
#define IPC_POINTER_BUFFER_SIZE 0x500u
#define IPC_SUB_MARKER 0x5B5B5B5Bu
#define IPC_BSS_BYTES 0x100u
enum {
  IPC_LOG_CONNECT,
  IPC_LOG_REGISTER,
  IPC_LOG_GET_SERVICE,
  IPC_LOG_ECHO,
  IPC_LOG_ECHO_RESULT,
  IPC_LOG_ECHO_WORD,
  IPC_LOG_CLOSE_SERVICE,
  IPC_LOG_CLOSE_SM,
  /* v3.53, from 0x20 */
  IPC_LOG_CONVERT,
  IPC_LOG_CONVERT_RESULT,
  IPC_LOG_CONVERT_ID,
  IPC_LOG_DOMAIN_ECHO,
  IPC_LOG_DOMAIN_ECHO_RESULT,
  IPC_LOG_DOMAIN_ECHO_WORD,
  IPC_LOG_OPEN_SUB,
  IPC_LOG_OPEN_SUB_RESULT,
  IPC_LOG_OPEN_SUB_COUNT,
  IPC_LOG_SUB_ID,
  IPC_LOG_SUB_CALL,
  IPC_LOG_SUB_CALL_RESULT,
  IPC_LOG_SUB_CALL_WORD,
  IPC_LOG_SUB_CLOSE,
  IPC_LOG_SUB_CLOSE_RESULT,
  IPC_LOG_QUERY,
  IPC_LOG_QUERY_RESULT,
  IPC_LOG_QUERY_SIZE,
};
static const NRO_Insn k_ipc_program[] = {
    {0x000, 0x14000020u}, /* start: b main */
    {0x080, 0x1000FC13u}, /* adr x19, log */
    {0x084, 0x10007BF7u}, /* adr x23, templates */
    {0x088, 0xD53BD074u}, /* mrs x20, tpidrro_el0 */
    {0x08C, 0x910302E1u}, /* add x1, x23, #0xC0 */
    {0x090, 0xD40003E1u}, /* svc #0x1f */
    {0x094, 0xB9000260u}, /* str w0, [x19, #0] */
    {0x098, 0x2A0103F5u}, /* mov w21, w1 */
    {0x09C, 0xAA1703E0u}, /* mov x0, x23 */
    {0x0A0, 0x94000053u}, /* bl copy */
    {0x0A4, 0x2A1503E0u}, /* mov w0, w21 */
    {0x0A8, 0xD4000421u}, /* svc #0x21 */
    {0x0AC, 0xB9000660u}, /* str w0, [x19, #4] */
    {0x0B0, 0x910102E0u}, /* add x0, x23, #0x40 */
    {0x0B4, 0x9400004Eu}, /* bl copy */
    {0x0B8, 0x2A1503E0u}, /* mov w0, w21 */
    {0x0BC, 0xD4000421u}, /* svc #0x21 */
    {0x0C0, 0xB9000A60u}, /* str w0, [x19, #8] */
    {0x0C4, 0xB9400E96u}, /* ldr w22, [x20, #0xc] */
    {0x0C8, 0x910202E0u}, /* add x0, x23, #0x80 */
    {0x0CC, 0x94000048u}, /* bl copy */
    {0x0D0, 0x2A1603E0u}, /* mov w0, w22 */
    {0x0D4, 0xD4000421u}, /* svc #0x21 */
    {0x0D8, 0xB9000E60u}, /* str w0, [x19, #0xc] */
    {0x0DC, 0xB9401A80u}, /* ldr w0, [x20, #0x18] */
    {0x0E0, 0xB9001260u}, /* str w0, [x19, #0x10] */
    {0x0E4, 0xB9402280u}, /* ldr w0, [x20, #0x20] */
    {0x0E8, 0xB9001660u}, /* str w0, [x19, #0x14] */
    {0x0EC, 0x910502E0u}, /* add x0, x23, #0x140 */
    {0x0F0, 0x9400003Fu}, /* bl copy */
    {0x0F4, 0x2A1603E0u}, /* mov w0, w22 */
    {0x0F8, 0xD4000421u}, /* svc #0x21 */
    {0x0FC, 0xB9002260u}, /* str w0, [x19, #0x20] */
    {0x100, 0xB9401A80u}, /* ldr w0, [x20, #0x18] */
    {0x104, 0xB9002660u}, /* str w0, [x19, #0x24] */
    {0x108, 0xB9402280u}, /* ldr w0, [x20, #0x20] */
    {0x10C, 0xB9002A60u}, /* str w0, [x19, #0x28] */
    {0x110, 0x910602E0u}, /* add x0, x23, #0x180 */
    {0x114, 0x94000036u}, /* bl copy */
    {0x118, 0x2A1603E0u}, /* mov w0, w22 */
    {0x11C, 0xD4000421u}, /* svc #0x21 */
    {0x120, 0xB9002E60u}, /* str w0, [x19, #0x2c] */
    {0x124, 0xB9402A80u}, /* ldr w0, [x20, #0x28] */
    {0x128, 0xB9003260u}, /* str w0, [x19, #0x30] */
    {0x12C, 0xB9403280u}, /* ldr w0, [x20, #0x30] */
    {0x130, 0xB9003660u}, /* str w0, [x19, #0x34] */
    {0x134, 0x910702E0u}, /* add x0, x23, #0x1c0 */
    {0x138, 0x9400002Du}, /* bl copy */
    {0x13C, 0x2A1603E0u}, /* mov w0, w22 */
    {0x140, 0xD4000421u}, /* svc #0x21 */
    {0x144, 0xB9003A60u}, /* str w0, [x19, #0x38] */
    {0x148, 0xB9402A80u}, /* ldr w0, [x20, #0x28] */
    {0x14C, 0xB9003E60u}, /* str w0, [x19, #0x3c] */
    {0x150, 0xB9401280u}, /* ldr w0, [x20, #0x10] */
    {0x154, 0xB9004260u}, /* str w0, [x19, #0x40] */
    {0x158, 0xB9403298u}, /* ldr w24, [x20, #0x30] */
    {0x15C, 0xB9004678u}, /* str w24, [x19, #0x44] */
    {0x160, 0x910802E0u}, /* add x0, x23, #0x200 */
    {0x164, 0x94000022u}, /* bl copy */
    {0x168, 0xB9001698u}, /* str w24, [x20, #0x14] */
    {0x16C, 0x2A1603E0u}, /* mov w0, w22 */
    {0x170, 0xD4000421u}, /* svc #0x21 */
    {0x174, 0xB9004A60u}, /* str w0, [x19, #0x48] */
    {0x178, 0xB9402A80u}, /* ldr w0, [x20, #0x28] */
    {0x17C, 0xB9004E60u}, /* str w0, [x19, #0x4c] */
    {0x180, 0xB9403280u}, /* ldr w0, [x20, #0x30] */
    {0x184, 0xB9005260u}, /* str w0, [x19, #0x50] */
    {0x188, 0x910902E0u}, /* add x0, x23, #0x240 */
    {0x18C, 0x94000018u}, /* bl copy */
    {0x190, 0xB9001698u}, /* str w24, [x20, #0x14] */
    {0x194, 0x2A1603E0u}, /* mov w0, w22 */
    {0x198, 0xD4000421u}, /* svc #0x21 */
    {0x19C, 0xB9005660u}, /* str w0, [x19, #0x54] */
    {0x1A0, 0xB9402A80u}, /* ldr w0, [x20, #0x28] */
    {0x1A4, 0xB9005A60u}, /* str w0, [x19, #0x58] */
    {0x1A8, 0x910A02E0u}, /* add x0, x23, #0x280 */
    {0x1AC, 0x94000010u}, /* bl copy */
    {0x1B0, 0x2A1603E0u}, /* mov w0, w22 */
    {0x1B4, 0xD4000421u}, /* svc #0x21 */
    {0x1B8, 0xB9005E60u}, /* str w0, [x19, #0x5c] */
    {0x1BC, 0xB9401A80u}, /* ldr w0, [x20, #0x18] */
    {0x1C0, 0xB9006260u}, /* str w0, [x19, #0x60] */
    {0x1C4, 0x79404280u}, /* ldrh w0, [x20, #0x20] */
    {0x1C8, 0xB9006660u}, /* str w0, [x19, #0x64] */
    {0x1CC, 0x2A1603E0u}, /* mov w0, w22 */
    {0x1D0, 0xD40002C1u}, /* svc #0x16 */
    {0x1D4, 0xB9001A60u}, /* str w0, [x19, #0x18] */
    {0x1D8, 0x2A1503E0u}, /* mov w0, w21 */
    {0x1DC, 0xD40002C1u}, /* svc #0x16 */
    {0x1E0, 0xB9001E60u}, /* str w0, [x19, #0x1c] */
    {0x1E4, 0xD4000141u}, /* svc #0xa */
    {0x1E8, 0x14000000u}, /* b . */
    {0x1EC, 0xAD400400u}, /* copy: ldp q0, q1, [x0] */
    {0x1F0, 0xAD000680u}, /* stp q0, q1, [x20] */
    {0x1F4, 0xAD410400u}, /* ldp q0, q1, [x0, #32] */
    {0x1F8, 0xAD010680u}, /* stp q0, q1, [x20, #32] */
    {0x1FC, 0xD65F03C0u}, /* ret */
};

static HLE_Service_Result ipc_echo(Service_Object *self, const IPC_Request *req,
                                   IPC_Response *res) {
  (void)self;
  if (req->a_count != 1 || req->b_count != 1 || req->a_buffers[0].size > IPC_SOURCE_BYTES ||
      req->b_buffers[0].size < req->a_buffers[0].size) {
    return HLE_RESULT_INVALID_SIZE;
  }
  uint8_t bytes[IPC_SOURCE_BYTES];
  HLE_Service_Result r = ipc_buffer_read(req, &req->a_buffers[0], 0, bytes, req->a_buffers[0].size);
  if (r == HLE_RESULT_SUCCESS) {
    r = ipc_buffer_write(req, &req->b_buffers[0], 0, bytes, req->a_buffers[0].size);
  }
  const uint32_t copied = (uint32_t)req->a_buffers[0].size;
  if (r == HLE_RESULT_SUCCESS) CHECK(ipc_response_add_data(res, &copied, sizeof(copied)));
  return r;
}
static HLE_Service_Result ipc_sub_who(Service_Object *self, const IPC_Request *req,
                                      IPC_Response *res) {
  (void)self;
  (void)req;
  const uint32_t marker = IPC_SUB_MARKER;
  CHECK(ipc_response_add_data(res, &marker, sizeof(marker)));
  return HLE_RESULT_SUCCESS;
}
static const Service_Command k_ipc_sub_commands[] = {{0, ipc_sub_who, "WhoAmI"}};
static const Service_Interface k_ipc_sub_interface = {
    .name = "test-sub", .commands = k_ipc_sub_commands, .command_count = 1};

static HLE_Service_Result ipc_open_sub(Service_Object *self, const IPC_Request *req,
                                       IPC_Response *res) {
  (void)self;
  (void)req;
  CHECK(ipc_response_add_move_object(res, (Service_Object){&k_ipc_sub_interface, NULL}));
  return HLE_RESULT_SUCCESS;
}
static const Service_Command k_ipc_echo_commands[] = {{0, ipc_echo, "Echo"},
                                                      {1, ipc_open_sub, "OpenSub"}};
static const Service_Interface k_ipc_echo_interface = {
    .name = "test-ipc", .commands = k_ipc_echo_commands, .command_count = 2,
    .pointer_buffer_size = IPC_POINTER_BUFFER_SIZE};

/* The requests libnx's cmif.h builds, without handles or buffers unless
 * given: a Control request (cmifMakeControlRequest), a domain request to
 * `object` (cmifMakeRequest with object_id) or a domain Close
 * (cmifMakeCloseRequest). The data starts at 0x08, aligned to 0x10. */
static void put_control(uint8_t *at, uint32_t request_id) {
  put_word(at + 0x00, 5u);                    /* type Control */
  put_word(at + 0x04, (16u + 16u) / 4u);       /* padding + CmifInHeader */
  put_word(at + 0x10, 0x49434653u);           /* "SFCI" */
  put_word(at + 0x18, request_id);
}
static void put_domain_request(uint8_t *at, uint32_t object, uint32_t command) {
  put_word(at + 0x00, 4u);                    /* type Request */
  put_word(at + 0x04, (16u + 16u + 16u) / 4u); /* padding + domain header + CmifInHeader */
  put_word(at + 0x10, 1u | (16u << 16));      /* SendMessage, data_size = CmifInHeader */
  put_word(at + 0x14, object);
  put_word(at + 0x20, 0x49434653u);
  put_word(at + 0x28, command);
}
static void put_domain_close(uint8_t *at, uint32_t object) {
  put_word(at + 0x00, 4u);
  put_word(at + 0x04, (16u + 16u) / 4u);
  put_word(at + 0x10, 2u); /* Close */
  put_word(at + 0x14, object);
}

static void put_template(uint8_t *at, const Fixture_IPC_Message *message) {
  uint8_t buf[FIXTURE_IPC_BUFFER_BYTES];
  fixture_ipc_load(buf, message);
  memcpy(at, buf, IPC_TEMPLATE_BYTES);
}

static void test_ipc_end_to_end(void) {
  static uint8_t text[0x1000];
  memset(text, 0, sizeof(text));
  for (size_t i = 0; i < sizeof(k_ipc_program) / sizeof(k_ipc_program[0]); i++) {
    put_word(text + k_ipc_program[i].offset, k_ipc_program[i].word);
  }
  /* The module loads at the start of the address space (no ASLR), so the
   * echo's buffer addresses are known here. */
  const uint64_t rodata_gva = ADDRESS_SPACE_39_START + NRO_RODATA_OFFSET;
  const uint64_t log_gva = ADDRESS_SPACE_39_START + THREADS_DATA_OFFSET;
  static uint8_t rodata[IPC_RODATA_BYTES];
  memset(rodata, 0, sizeof(rodata));
  put_template(rodata + IPC_REGISTER_AT, &k_fixture_register_client);
  put_template(rodata + IPC_GET_SERVICE_AT, &k_fixture_get_service_fsp);
  memcpy(rodata + IPC_GET_SERVICE_AT + FIXTURE_GET_SERVICE_DATA_OFFSET, "test-ipc", 8);
  /* hipc.h: one A and one B descriptor, no special header; 8 data words
   * (16 bytes of padding, the CMIF header). */
  uint8_t *echo = rodata + IPC_ECHO_AT;
  put_word(echo + 0x00, 0x01100004u); /* type 4, num_a 1, num_b 1 */
  put_word(echo + 0x04, 8u);
  put_word(echo + 0x08, IPC_SOURCE_BYTES); /* A: size, address 31:0, mode 0 */
  put_word(echo + 0x0C, (uint32_t)(rodata_gva + IPC_SOURCE_AT));
  put_word(echo + 0x10, (uint32_t)((rodata_gva + IPC_SOURCE_AT) >> 32) << 28);
  put_word(echo + 0x14, 0x40u); /* B */
  put_word(echo + 0x18, (uint32_t)(log_gva + IPC_DEST_AT));
  put_word(echo + 0x1C, (uint32_t)((log_gva + IPC_DEST_AT) >> 32) << 28);
  put_word(echo + 0x20, 0x49434653u); /* "SFCI", version 0, command 0, token 0 */
  CHECK((rodata_gva + IPC_SOURCE_AT) >> 36 == 0 && (log_gva + IPC_DEST_AT) >> 36 == 0);
  memcpy(rodata + IPC_PORT_NAME_AT, "sm:", 4);
  /* v3.53. The domain echo: A and B at 0x08 and 0x14, so the data words
   * start at 0x20, already aligned: domain header, then SFCI. */
  put_control(rodata + IPC_CONVERT_AT, 0);
  uint8_t *decho = rodata + IPC_DOMAIN_ECHO_AT;
  put_word(decho + 0x00, 0x01100004u);
  put_word(decho + 0x04, (16u + 16u + 16u) / 4u);
  put_word(decho + 0x08, IPC_SOURCE_BYTES);
  put_word(decho + 0x0C, (uint32_t)(rodata_gva + IPC_SOURCE_AT));
  put_word(decho + 0x10, (uint32_t)((rodata_gva + IPC_SOURCE_AT) >> 32) << 28);
  put_word(decho + 0x14, 0x40u);
  put_word(decho + 0x18, (uint32_t)(log_gva + IPC_DOMAIN_DEST_AT));
  put_word(decho + 0x1C, (uint32_t)((log_gva + IPC_DOMAIN_DEST_AT) >> 32) << 28);
  put_word(decho + 0x20, 1u | (16u << 16));
  put_word(decho + 0x24, 1u); /* object 1: the converted session's own */
  put_word(decho + 0x30, 0x49434653u);
  put_domain_request(rodata + IPC_OPEN_SUB_AT, 1u, 1u);
  put_domain_request(rodata + IPC_SUB_CALL_AT, 0u, 0u); /* object id patched in */
  put_domain_close(rodata + IPC_SUB_CLOSE_AT, 0u);       /* object id patched in */
  put_control(rodata + IPC_QUERY_AT, 3);
  for (uint32_t i = 0; i < IPC_SOURCE_BYTES; i++) rodata[IPC_SOURCE_AT + i] = (uint8_t)(0xA0u + i);
  uint8_t data[IPC_LOG_BYTES];
  memset(data, 0xFF, sizeof(data));
  Fixture_NRO_Params p;
  memset(&p, 0, sizeof(p));
  p.text = (Fixture_NRO_Segment){text, sizeof(text), 0};
  p.rodata = (Fixture_NRO_Segment){rodata, sizeof(rodata), NRO_RODATA_OFFSET};
  p.data = (Fixture_NRO_Segment){data, sizeof(data), THREADS_DATA_OFFSET};
  p.bss_size = IPC_BSS_BYTES;
  Fixture_Buffer image;
  fixture_build_nro(&p, &image);
  const Byte_Source source = byte_source_from_memory(image.bytes, image.size);

  Emulator emu;
  CHECK_OK(emulator_create(&emu));
  emu.deterministic_time = true;
  CHECK_OK(emulator_load_program(&emu, &source, 0));
  const uint8_t name[SM_SERVICE_NAME_BYTES] = {'t', 'e', 's', 't', '-', 'i', 'p', 'c'};
  CHECK_OK(sm_register_service(&emu.sm, name, &k_ipc_echo_interface, NULL));
  Scheduler_Slice slice;
  uint32_t slices = 0;
  do {
    slice = emulator_run_slice(&emu, 4, 0);
    slices++;
  } while (slice.kind != SCHEDULER_SLICE_STOPPED && slices < 16);

  if (strcmp(emu.cpu_backend->name, "interpreter") == 0) {
    CHECK(slice.stop_reason == SCHEDULER_STOP_ALL_EXITED);
    CHECK(read_u32(&emu, log_gva + 4u * IPC_LOG_CONNECT) == HLE_RESULT_SUCCESS);
    CHECK(read_u32(&emu, log_gva + 4u * IPC_LOG_REGISTER) == HLE_RESULT_SUCCESS);
    CHECK(read_u32(&emu, log_gva + 4u * IPC_LOG_GET_SERVICE) == HLE_RESULT_SUCCESS);
    CHECK(read_u32(&emu, log_gva + 4u * IPC_LOG_ECHO) == HLE_RESULT_SUCCESS);
    CHECK(read_u32(&emu, log_gva + 4u * IPC_LOG_ECHO_RESULT) == HLE_RESULT_SUCCESS);
    CHECK(read_u32(&emu, log_gva + 4u * IPC_LOG_ECHO_WORD) == IPC_SOURCE_BYTES);
    CHECK(read_u32(&emu, log_gva + 4u * IPC_LOG_CLOSE_SERVICE) == HLE_RESULT_SUCCESS);
    CHECK(read_u32(&emu, log_gva + 4u * IPC_LOG_CLOSE_SM) == HLE_RESULT_SUCCESS);
    uint8_t got[IPC_SOURCE_BYTES + 1];
    CHECK_OK(vmm_read_block(emu.vmm, log_gva + IPC_DEST_AT, got, sizeof(got)));
    CHECK(memcmp(got, rodata + IPC_SOURCE_AT, IPC_SOURCE_BYTES) == 0);
    CHECK(got[IPC_SOURCE_BYTES] == 0); /* .bss past the copy untouched */
    /* v3.53: the domain part. */
    const uint32_t ok_words[] = {IPC_LOG_CONVERT,         IPC_LOG_CONVERT_RESULT,
                                 IPC_LOG_DOMAIN_ECHO,     IPC_LOG_DOMAIN_ECHO_RESULT,
                                 IPC_LOG_OPEN_SUB,        IPC_LOG_OPEN_SUB_RESULT,
                                 IPC_LOG_SUB_CALL,        IPC_LOG_SUB_CALL_RESULT,
                                 IPC_LOG_SUB_CLOSE,       IPC_LOG_SUB_CLOSE_RESULT,
                                 IPC_LOG_QUERY,           IPC_LOG_QUERY_RESULT};
    for (size_t i = 0; i < sizeof(ok_words) / sizeof(ok_words[0]); i++) {
      CHECK(read_u32(&emu, log_gva + 4u * ok_words[i]) == HLE_RESULT_SUCCESS);
    }
    CHECK(read_u32(&emu, log_gva + 4u * IPC_LOG_CONVERT_ID) == 1);
    CHECK(read_u32(&emu, log_gva + 4u * IPC_LOG_DOMAIN_ECHO_WORD) == IPC_SOURCE_BYTES);
    CHECK_OK(vmm_read_block(emu.vmm, log_gva + IPC_DOMAIN_DEST_AT, got, IPC_SOURCE_BYTES));
    CHECK(memcmp(got, rodata + IPC_SOURCE_AT, IPC_SOURCE_BYTES) == 0);
    CHECK(read_u32(&emu, log_gva + 4u * IPC_LOG_OPEN_SUB_COUNT) == 1);
    CHECK(read_u32(&emu, log_gva + 4u * IPC_LOG_SUB_ID) == 2);
    CHECK(read_u32(&emu, log_gva + 4u * IPC_LOG_SUB_CALL_WORD) == IPC_SUB_MARKER);
    CHECK(read_u32(&emu, log_gva + 4u * IPC_LOG_QUERY_SIZE) == IPC_POINTER_BUFFER_SIZE);
    for (uint32_t i = 0; i < IPC_MAX_DOMAINS; i++) CHECK(!emu.hle.domains.in_use[i]);
    for (uint32_t i = 0; i < IPC_MAX_SESSIONS; i++) CHECK(!emu.hle.sessions.in_use[i]);
  }
  emulator_unload_program(&emu);
  CHECK(emu.pages.used_bytes == 0);
  emulator_destroy(&emu);
  fixture_buffer_free(&image);
}

/* --- Phase 3 present hook (§6, v3.54): the guest draws a gradient into
 * .bss, the host publishes it into a framebuffer slot. ------------------ */

/* Placed at 0x80, after `b #0x80` over the NRO header (bytes 0x10..0x80).
 * Assembled with llvm-mc and checked against Keystone; ADR also packed by
 * hand:
 *     adr    x0, #0x2f80          ; .bss at 0x3000: the surface
 *     mov    w1, #0               ; y
 *     mov    w4, #272             ; stride
 *   yloop:
 *     mov    w2, #0               ; x
 *     umaddl x3, w1, w4, x0       ; row
 *   xloop:
 *     lsl    w5, w2, #2           ; R = 4x
 *     lsl    w6, w1, #3           ; G = 8y
 *     orr    w5, w5, w6, lsl #8
 *     add    w6, w2, w1           ; B = (x + y) & 0xFF
 *     and    w6, w6, #0xff
 *     orr    w5, w5, w6, lsl #16
 *     orr    w5, w5, #0xff000000  ; A = 0xFF
 *     str    w5, [x3, x2, lsl #2]
 *     add    w2, w2, #1
 *     cmp    w2, #64
 *     b.ne   xloop
 *     add    w1, w1, #1
 *     cmp    w1, #32
 *     b.ne   yloop
 *     movz   x7, #0x600d          ; done
 *     b      .                                                          */
static const uint32_t k_present_program[] = {
    0x10017c00,
    0x52800001,
    0x52802204,
    0x52800002,
    0x9ba40023,
    0x531e7445,
    0x531d7026,
    0x2a0620a5,
    0x0b010046,
    0x12001cc6,
    0x2a0640a5,
    0x32081ca5,
    0xb8227865,
    0x11000442,
    0x7101005f,
    0x54fffec1,
    0x11000421,
    0x7100803f,
    0x54fffe21,
    0xd28c01a7,
    0x14000000,
};
#define PRESENT_BRANCH_OVER_HEADER 0x14000020u /* b #0x80 */
#define PRESENT_CODE_OFFSET 0x80u
#define PRESENT_DATA_OFFSET 0x2000u
#define PRESENT_BSS_OFFSET 0x3000u
#define PRESENT_BSS_BYTES 0x3000u
#define PRESENT_WIDTH 64u
#define PRESENT_HEIGHT 32u
#define PRESENT_STRIDE 272u
#define PRESENT_DONE 0x600Du

/* The gradient's pixel, worked out here rather than read back. */
static void present_expected(uint32_t x, uint32_t y, uint8_t out[4]) {
  out[0] = (uint8_t)(x * 4u);
  out[1] = (uint8_t)(y * 8u);
  out[2] = (uint8_t)((x + y) & 0xFFu);
  out[3] = 0xFF;
}

static void test_present_end_to_end(void) {
  static uint8_t text[0x100];
  static uint8_t data[0x1000];
  memset(text, 0, sizeof(text));
  memset(data, 0, sizeof(data));
  put_word(text, PRESENT_BRANCH_OVER_HEADER);
  for (size_t i = 0; i < sizeof(k_present_program) / sizeof(k_present_program[0]); i++) {
    put_word(text + PRESENT_CODE_OFFSET + i * 4, k_present_program[i]);
  }
  Fixture_NRO_Params p;
  memset(&p, 0, sizeof(p));
  p.text = (Fixture_NRO_Segment){text, sizeof(text), 0};
  p.rodata = (Fixture_NRO_Segment){data, 8, 0x1000};
  p.data = (Fixture_NRO_Segment){data, sizeof(data), PRESENT_DATA_OFFSET};
  p.bss_size = PRESENT_BSS_BYTES;
  Fixture_Buffer image;
  fixture_build_nro(&p, &image);
  const Byte_Source source = byte_source_from_memory(image.bytes, image.size);

  Emulator emu;
  CHECK_OK(emulator_create(&emu));
  emu.deterministic_time = true;
  CHECK_CODE(emulator_present_guest_surface(&emu, PRESENT_BSS_OFFSET, PRESENT_WIDTH,
                                            PRESENT_HEIGHT, PRESENT_STRIDE),
             RESULT_INVALID_ARGUMENT); /* nothing loaded */
  CHECK_OK(emulator_load_program(&emu, &source, 0));
  CHECK(framebuffer_publish_count() == 0);

  const CPU_Backend *cpu = emu.cpu_backend;
  const bool runs = strcmp(cpu->name, "interpreter") == 0;
  if (runs) {
    CHECK(emulator_run_slice(&emu, 4, 0).kind == SCHEDULER_SLICE_RUNNING);
    CHECK(cpu->get_register_file(emu.cpu_state)->x[7] == PRESENT_DONE);
  }
  CHECK_OK(emulator_present_guest_surface(&emu, PRESENT_BSS_OFFSET, PRESENT_WIDTH, PRESENT_HEIGHT,
                                          PRESENT_STRIDE));
  CHECK(framebuffer_publish_count() == 1);
  const Framebuffer_Slot_Info info = framebuffer_slot_info(0);
  CHECK(info.width == PRESENT_WIDTH && info.height == PRESENT_HEIGHT);
  CHECK(info.stride_bytes == PRESENT_WIDTH * 4 && info.format == FRAMEBUFFER_FORMAT_RGBA8888);
  const uint8_t *px = framebuffer_slot_pixels(0);
  for (uint32_t y = 0; y < PRESENT_HEIGHT; y++) {
    for (uint32_t x = 0; x < PRESENT_WIDTH; x++) {
      uint8_t want[4] = {0, 0, 0, 0}; /* without a CPU, .bss stays zero */
      if (runs) present_expected(x, y, want);
      CHECK(memcmp(px + (y * PRESENT_WIDTH + x) * 4, want, 4) == 0);
    }
  }

  /* The second frame fills slot 1; the third waits for the consumer. */
  CHECK_OK(emulator_present_guest_surface(&emu, PRESENT_BSS_OFFSET, PRESENT_WIDTH, PRESENT_HEIGHT,
                                          PRESENT_STRIDE));
  CHECK_CODE(emulator_present_guest_surface(&emu, PRESENT_BSS_OFFSET, PRESENT_WIDTH,
                                            PRESENT_HEIGHT, PRESENT_STRIDE),
             RESULT_WOULD_BLOCK);
  framebuffer_store_consume(2);
  /* A surface running past the image faults; one far past wraps safely. */
  CHECK_CODE(emulator_present_guest_surface(&emu, PRESENT_BSS_OFFSET + PRESENT_BSS_BYTES - 16,
                                            PRESENT_WIDTH, 1, PRESENT_STRIDE),
             RESULT_MEMORY_FAULT);
  CHECK_CODE(emulator_present_guest_surface(&emu, UINT64_MAX - 8, PRESENT_WIDTH, 1,
                                            PRESENT_STRIDE),
             RESULT_MEMORY_FAULT);

  CHECK(framebuffer_publish_count() == 2);

  emulator_unload_program(&emu);
  CHECK_CODE(emulator_present_guest_surface(&emu, PRESENT_BSS_OFFSET, PRESENT_WIDTH,
                                            PRESENT_HEIGHT, PRESENT_STRIDE),
             RESULT_INVALID_ARGUMENT);
  emulator_destroy(&emu);
  fixture_buffer_free(&image);
}

int main(void) {
  /* Build main.npdm, wrap it and two NSO stand-ins in a PFS0, put a RomFS
   * beside it, and wrap both sections in an NCA. */
  Fixture_NPDM_Params npdm_params;
  memset(&npdm_params, 0, sizeof(npdm_params));
  npdm_params.flags = 0x01 | (3 << 1);
  npdm_params.main_thread_priority = 44;
  npdm_params.main_thread_stack_size = 0x80000;
  npdm_params.name = "Smoke";
  npdm_params.program_id_min = PROGRAM_ID;
  npdm_params.program_id_max = PROGRAM_ID;
  npdm_params.acid_capabilities = k_caps;
  npdm_params.acid_capability_count = 2;
  npdm_params.program_id = PROGRAM_ID;
  npdm_params.aci0_capabilities = k_caps;
  npdm_params.aci0_capability_count = 2;
  Fixture_Buffer npdm_image;
  fixture_build_npdm(&npdm_params, &npdm_image);

  /* `rtld`: a tiny NSO (.text only); `main`: a compressed .text and a
   * raw .data. */
  for (size_t i = 0; i < sizeof(k_rtld_text); i++) k_rtld_text[i] = (uint8_t)(0xD4 + i % 5);
  Fixture_NSO_Params rtld_params;
  memset(&rtld_params, 0, sizeof(rtld_params));
  rtld_params.text = (Fixture_NSO_Segment){k_rtld_text, sizeof(k_rtld_text), 0, true, false};
  rtld_params.rodata = (Fixture_NSO_Segment){"", 0, 0x1000, false, false};
  rtld_params.data = (Fixture_NSO_Segment){"", 0, 0x1000, false, false};
  Fixture_Buffer rtld_nso_image;
  fixture_build_nso(&rtld_params, &rtld_nso_image);

  for (size_t i = 0; i < sizeof(k_main_text); i++) k_main_text[i] = (uint8_t)(i % 17);
  Fixture_NSO_Params nso_params;
  memset(&nso_params, 0, sizeof(nso_params));
  nso_params.text = (Fixture_NSO_Segment){k_main_text, sizeof(k_main_text), 0, true, true};
  nso_params.rodata = (Fixture_NSO_Segment){"", 0, 0x2000, false, false};
  nso_params.data = (Fixture_NSO_Segment){k_main_data, sizeof(k_main_data), 0x2000, false, false};
  nso_params.bss_size = 0x100;
  Fixture_Buffer main_nso_image;
  fixture_build_nso(&nso_params, &main_nso_image);

  const Fixture_File exefs_files[] = {
      {EXEFS_FILE_NPDM, npdm_image.bytes, npdm_image.size},
      {EXEFS_FILE_RTLD, rtld_nso_image.bytes, rtld_nso_image.size},
      {EXEFS_FILE_MAIN, main_nso_image.bytes, main_nso_image.size},
  };
  Fixture_Buffer exefs_image;
  fixture_build_pfs0(exefs_files, 3, &exefs_image);

  const Fixture_RomFS_Entry romfs_entries[] = {
      {"/textures", true, NULL, 0},
      {"/textures/sky.tex", false, k_texture, sizeof(k_texture) - 1},
  };
  Fixture_Buffer romfs_image;
  fixture_build_romfs(romfs_entries, 2, 0, &romfs_image);

  Fixture_NCA_Section sections[4];
  memset(sections, 0, sizeof(sections));
  sections[0] = (Fixture_NCA_Section){true, FIXTURE_NCA_FS_TYPE_PFS0, FIXTURE_NCA_HASH_SHA256, 3, &exefs_image, 0x200};
  sections[1] = (Fixture_NCA_Section){true, FIXTURE_NCA_FS_TYPE_ROMFS, FIXTURE_NCA_HASH_IVFC, 3, &romfs_image, 0x200};
  Fixture_Buffer nca_image;
  fixture_build_nca(NCA_MAGIC_NCA3, 0, PROGRAM_ID, sections, &nca_image);

  /* --- The bootstrap path. --- */
  Byte_Source file = byte_source_from_memory(nca_image.bytes, nca_image.size);
  Arena arena;
  CHECK(arena_create(&arena, ARENA_BYTES));

  NCA_File nca;
  CHECK_OK(nca_open(&file, &nca));
  CHECK(nca.header.content_type == NCA_CONTENT_PROGRAM);
  CHECK(nca.header.program_id == PROGRAM_ID);

  const int exefs_index = nca_find_section(&nca, NCA_FS_PARTITION_FS);
  CHECK(exefs_index == 0);
  CHECK_OK(nca_probe_section(&nca, (uint32_t)exefs_index));
  ExeFS exefs;
  CHECK_OK(exefs_open(nca_section_source(&nca, (uint32_t)exefs_index), &arena, &exefs));
  CHECK(exefs.file_count == 3);

  const ExeFS_Entry *npdm_entry = exefs_find(&exefs, EXEFS_FILE_NPDM);
  CHECK(npdm_entry != NULL);
  uint8_t *npdm_bytes = ARENA_ALLOC_ARRAY(&arena, uint8_t, npdm_entry->size);
  CHECK(npdm_bytes != NULL);
  CHECK_OK(exefs_read(&exefs, npdm_entry, 0, npdm_bytes, npdm_entry->size));
  NPDM npdm;
  CHECK_OK(npdm_parse(npdm_bytes, npdm_entry->size, &npdm));
  CHECK(strcmp(npdm.name, "Smoke") == 0);
  CHECK(npdm.address_space == NPDM_ADDRESS_SPACE_64_BIT_39);
  CHECK(npdm.main_thread_stack_size == 0x80000);
  CHECK(npdm.program_id == nca.header.program_id);
  CHECK(npdm_svc_allowed(&npdm, 7) && !npdm_svc_allowed(&npdm, 8));

  /* `main` through the ExeFS slice: header, then a decompressed segment
   * staged in the shared arena, then a raw one. */
  Byte_Source_Slice main_nso_source;
  CHECK_OK(exefs_entry_source(&exefs, exefs_find(&exefs, EXEFS_FILE_MAIN), &main_nso_source));
  NSO main_nso;
  CHECK_OK(nso_open(&main_nso_source.source, &main_nso));
  CHECK(main_nso.segments[NSO_SEGMENT_TEXT].is_compressed);
  CHECK(main_nso.segments[NSO_SEGMENT_TEXT].memory_size == sizeof(k_main_text));
  CHECK(main_nso.image_size == 0x3000);
  uint8_t *text = ARENA_ALLOC_ARRAY(&arena, uint8_t, sizeof(k_main_text));
  CHECK(text != NULL);
  CHECK_OK(nso_read_segment(&main_nso, NSO_SEGMENT_TEXT, &arena, text, sizeof(k_main_text)));
  CHECK(memcmp(text, k_main_text, sizeof(k_main_text)) == 0);
  char probe[32];
  CHECK_OK(nso_read_segment(&main_nso, NSO_SEGMENT_DATA, NULL, (uint8_t *)probe, sizeof(probe)));
  CHECK(memcmp(probe, k_main_data, sizeof(k_main_data)) == 0);

  const int romfs_index = nca_find_section(&nca, NCA_FS_ROMFS);
  CHECK(romfs_index == 1);
  CHECK_OK(nca_probe_section(&nca, (uint32_t)romfs_index));
  RomFS romfs;
  CHECK_OK(romfs_open(nca_section_source(&nca, (uint32_t)romfs_index), &arena, &romfs));
  RomFS_File_Entry sky;
  CHECK_OK(romfs_find_file(&romfs, "/textures/sky.tex", &sky));
  CHECK(sky.data_size == sizeof(k_texture) - 1);
  CHECK_OK(romfs_read_file(&romfs, &sky, 0, probe, sky.data_size));
  CHECK(memcmp(probe, k_texture, sky.data_size) == 0);
  /* And through the NCA file itself: the slice chain resolves to the
   * right absolute offset. */
  CHECK(memcmp(nca_image.bytes + nca.header.sections[1].data_offset + (sky.data_offset), k_texture,
               sky.data_size) == 0);

  /* --- Steps 1-4 through the emulator: "load a game". --- */
  Emulator emu;
  CHECK_OK(emulator_create(&emu));
  CHECK(!emu.program_loaded);
  CHECK_OK(emulator_load_program(&emu, &file, 0));
  CHECK(emu.program_loaded);
  CHECK(emu.process.module_count == 2);
  CHECK(strcmp(emu.process.modules[0].name, EXEFS_FILE_RTLD) == 0);
  CHECK(strcmp(emu.process.modules[1].name, EXEFS_FILE_MAIN) == 0);
  CHECK(emu.process.entry_point == ADDRESS_SPACE_39_START);
  CHECK(emu.process.modules[1].base_gva == ADDRESS_SPACE_39_START + 0x1000);
  CHECK(strcmp(emu.process.npdm.name, "Smoke") == 0);
  /* rtld's bytes are in guest memory, executable, and the main thread
   * is parked on them. */
  uint8_t rtld_probe[sizeof(k_rtld_text)];
  CHECK_OK(vmm_read_block(emu.vmm, emu.process.entry_point, rtld_probe, sizeof(rtld_probe)));
  CHECK(memcmp(rtld_probe, k_rtld_text, sizeof(k_rtld_text)) == 0);
  /* The present hook names surfaces from main's base, never below it: an
   * offset that wraps onto rtld (mapped, readable) is out of range. */
  {
    const uint64_t below = emu.process.modules[1].base_gva - emu.process.modules[0].base_gva;
    CHECK_CODE(emulator_present_guest_surface(&emu, UINT64_MAX - below + 1u, 4, 1, 16),
               RESULT_MEMORY_FAULT);
    CHECK(framebuffer_publish_count() == 0);
    CHECK_OK(emulator_present_guest_surface(&emu, 0, 4, 1, 16)); /* main's own .text */
    framebuffer_reset();
  }
  VMM_Region_Info info;
  CHECK_OK(vmm_query(emu.vmm, emu.process.entry_point, &info));
  CHECK(info.is_mapped && info.perms == VMM_PERM_RX);
  const CPU_Register_File *regs = emu.cpu_backend->get_register_file(emu.cpu_state);
  CHECK(regs->pc == emu.process.entry_point);
  CHECK(regs->x[0] == 0 && regs->x[1] == PROCESS_MAIN_THREAD_HANDLE);
  CHECK(regs->sp == emu.process.main_thread_stack.base + npdm.main_thread_stack_size);
  CHECK(emu.cpu_backend->get_sys_reg(emu.cpu_state, CPU_SYSREG_TPIDRRO_EL0) ==
        emu.process.main_thread_tls_gva);
  /* The noop backend still honors the bounded-run contract on it. A real
   * backend executes the fixture's placeholder bytes instead, which are not
   * valid A64, so it faults on the first instruction, at the entry point,
   * and the scheduler stops on the main thread. */
  {
    const Scheduler_Slice slice = emulator_run_slice(&emu, 4, 0);
    if (strcmp(emu.cpu_backend->name, "noop") == 0) {
      CHECK(slice.kind == SCHEDULER_SLICE_RUNNING);
    } else {
      CHECK(slice.kind == SCHEDULER_SLICE_STOPPED && slice.stop_reason == SCHEDULER_STOP_FAULT);
      CHECK(slice.stop_thread == &emu.main_thread);
      CHECK(emu.cpu_backend->get_fault_address(emu.cpu_state) == emu.process.entry_point);
    }
  }
  /* emulator_run is still the direct pass-through. */
  CHECK(emulator_run(&emu, 100) == (strcmp(emu.cpu_backend->name, "noop") == 0 ? CPU_EXIT_CYCLES_ELAPSED
                                                                                 : CPU_EXIT_FAULT));
  /* One program at a time; unload then reload works. */
  CHECK_CODE(emulator_load_program(&emu, &file, 0), RESULT_INVALID_ARGUMENT);
  emulator_unload_program(&emu);
  CHECK(!emu.program_loaded);
  CHECK(emu.scheduler.thread_count == 0 && !emu.scheduler.stopped);
  CHECK(emulator_run_slice(&emu, 4, 0).stop_reason == SCHEDULER_STOP_ALL_EXITED);
  /* Paused with nothing loaded: still STOPPED, never a silent idle. */
  emulator_pause(&emu);
  CHECK(emulator_run_slice(&emu, 4, 0).kind == SCHEDULER_SLICE_STOPPED);
  emulator_resume(&emu);
  CHECK_OK(vmm_query(emu.vmm, ADDRESS_SPACE_39_START, &info));
  CHECK(!info.is_mapped);
  CHECK(emu.pages.used_bytes == 0);
  CHECK_OK(emulator_load_program(&emu, &file, 0));
  CHECK(emu.program_loaded);

  /* --- The §1.6 user-facing path survives the composition. --- */
  memset(nca_image.bytes + FIXTURE_NCA_OFFSET_MAGIC, 0x5A, 4);
  NCA_File encrypted;
  Error err = nca_open(&file, &encrypted);
  CHECK(err.code == RESULT_ENCRYPTED_INPUT);
  CHECK(strstr(err.message, "docs/DUMP.md") != NULL);
  /* ...and through the emulator entry point, with the old program still
   * intact (the failure happens before anything is touched). */
  emulator_unload_program(&emu);
  err = emulator_load_program(&emu, &file, 0);
  CHECK(err.code == RESULT_ENCRYPTED_INPUT);
  CHECK(strstr(err.message, "docs/DUMP.md") != NULL);
  CHECK(!emu.program_loaded);
  emulator_destroy(&emu);

  arena_destroy(&arena);
  fixture_buffer_free(&nca_image);
  fixture_buffer_free(&romfs_image);
  fixture_buffer_free(&exefs_image);
  fixture_buffer_free(&main_nso_image);
  fixture_buffer_free(&rtld_nso_image);
  fixture_buffer_free(&npdm_image);
  test_nro_end_to_end();
  test_threads_end_to_end();
  test_sync_end_to_end();
  test_get_info_end_to_end();
  test_ipc_end_to_end();
  test_present_end_to_end();
  printf("[loader_smoke] passed\n");
  return 0;
}
