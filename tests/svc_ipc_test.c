/**
 * core/hle/kernel/svc_ipc unit test: ConnectToNamedPort, SendSyncRequest,
 * CloseHandle driven through hle_on_svc the way svc_memory_test.c drives
 * the memory SVCs - registers set by hand, state asserted through the
 * CPU backend, vmm, and (white-box, like svc_memory_test's
 * emu.process.heap_size checks) emu.hle.sessions directly.
 *
 * Requests are libnx's own bytes (ipc_fixtures.h) and responses are read
 * back with libnx's reading logic, so neither side reuses ipc.c's
 * understanding of the wire format. Guest-visible Results are asserted
 * against literal values derived from libnx's result.h, not against
 * hle.h's constants.
 */
#define CHECK_NAME "svc_ipc_test"
#include "check.h"

#include "common/arena.h"
#include "emulator.h"
#include "hle/hle.h"
#include "hle/kernel/event.h"
#include "hle/kernel/scheduler.h"
#include "hle/kernel/svc_ipc.h"
#include "hle/kernel/thread.h"
#include "hle/loader/nca_parse.h"
#include "ipc_fixtures.h"
#include "loader_fixtures.h"

#include <string.h>

#define PAGE VMM_PAGE_SIZE
#define STACK_BYTES 0x80000u
#define PROGRAM_ID 0x0100000000044000ull
#define LOAD_CYCLES 40u /* > IPC_MAX_SESSIONS: catches sessions surviving unload */

/* SVC ids, libnx svc.s. */
#define SVC_CLOSE_HANDLE 0x16u
#define SVC_CONNECT_TO_NAMED_PORT 0x1Fu
#define SVC_SEND_SYNC_REQUEST 0x21u

/* (description << 9) | module, descriptions from libnx result.h. */
#define EXPECT_KERNEL_OUT_OF_SESSIONS 0x0E01u    /* (7 << 9) | 1 */
#define EXPECT_KERNEL_NOT_IMPLEMENTED 0x4201u    /* (33 << 9) | 1 */
#define EXPECT_KERNEL_INVALID_ADDRESS 0xCC01u    /* (102 << 9) | 1 */
#define EXPECT_KERNEL_OUT_OF_HANDLES 0xD201u     /* (105 << 9) | 1 */
#define EXPECT_KERNEL_INVALID_HANDLE 0xE401u     /* (114 << 9) | 1 */
#define EXPECT_KERNEL_INVALID_MEMORY 0xD401u     /* (106 << 9) | 1 */
#define EXPECT_KERNEL_OUT_OF_RANGE 0xEE01u       /* (119 << 9) | 1 */
#define EXPECT_KERNEL_NOT_FOUND 0xF201u          /* (121 << 9) | 1 */
#define EXPECT_KERNEL_CONNECTION_CLOSED 0xF601u  /* (123 << 9) | 1 */
#define EXPECT_SM_NOT_REGISTERED 0x0E15u         /* (7 << 9) | 21 */
/* The service framework's (module 10), recalled (DESIGN.md §12, v3.53). */
#define EXPECT_SF_NOT_SUPPORTED 0x020Au          /* (1 << 9) | 10 */
#define EXPECT_SF_TARGET_NOT_FOUND 0x20A0Au      /* (261 << 9) | 10 */
#define EXPECT_SF_OUT_OF_DOMAIN_ENTRIES 0x25A0Au /* (301 << 9) | 10 */

static const uint32_t k_caps[] = {0x7u | (44u << 4) | (28u << 10) | (0u << 16) | (2u << 24),
                                  0xFu | (0xFFu << 5)};

/* A minimal single-module program wrapped in an NCA, so the test goes
 * through emulator_load_program/emulator_unload_program - the lifecycle
 * the session table has to follow. Not re-testing the loader. */
static Fixture_Buffer build_program_nca(void) {
  static uint8_t text[PAGE];
  memset(text, 0xC3, sizeof(text));
  Fixture_NSO_Params nso_params;
  memset(&nso_params, 0, sizeof(nso_params));
  nso_params.text = (Fixture_NSO_Segment){text, sizeof(text), 0, false, false};
  static const uint8_t empty_segment[1] = {0};
  nso_params.rodata = (Fixture_NSO_Segment){empty_segment, 0, (uint32_t)sizeof(text), false, false};
  nso_params.data = (Fixture_NSO_Segment){empty_segment, 0, (uint32_t)sizeof(text), false, false};
  uint8_t module_id[0x20];
  memset(module_id, 0xCD, sizeof(module_id));
  nso_params.module_id = module_id;
  Fixture_Buffer nso_image;
  fixture_buffer_init(&nso_image);
  fixture_build_nso(&nso_params, &nso_image);

  Fixture_NPDM_Params npdm_params;
  memset(&npdm_params, 0, sizeof(npdm_params));
  npdm_params.flags = (uint8_t)(0x01 | (3u << 1));
  npdm_params.main_thread_priority = 44;
  npdm_params.main_thread_stack_size = STACK_BYTES;
  npdm_params.name = "SvcIpcTest";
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
  CPU_Register_File *regs;
  uint64_t scratch_gva; /* mapped RW, unused by the program */
} Test_Env;

static void load(Test_Env *env, const Byte_Source *nca) {
  CHECK_OK(emulator_load_program(&env->emu, nca, 0));
  env->scratch_gva = env->emu.process.main_thread_stack.base;
}

static uint32_t sessions_in_use(const Emulator *emu) {
  uint32_t count = 0;
  for (uint32_t i = 0; i < IPC_MAX_SESSIONS; i++) count += emu->hle.sessions.in_use[i] ? 1u : 0u;
  return count;
}

static void svc(Test_Env *env, uint32_t id) { hle_on_svc(env->emu.cpu_state, id, &env->emu.hle); }

/* The session `handle` names; NULL if it names none (v3.49: the handle
 * table names a slot of the session storage). */
static IPC_Session *session_of(Test_Env *env, uint32_t handle) {
  uint32_t slot = 0;
  if (!handle_table_get(&env->emu.hle.handles, handle, KERNEL_OBJECT_SESSION, NULL, &slot)) {
    return NULL;
  }
  return ipc_session_at(&env->emu.hle.sessions, slot);
}

static uint32_t connect_port(Test_Env *env, const char *name) {
  CHECK_OK(vmm_write_block(env->emu.vmm, env->scratch_gva, name, strlen(name) + 1));
  env->regs->x[1] = env->scratch_gva;
  svc(env, SVC_CONNECT_TO_NAMED_PORT);
  return (uint32_t)env->regs->x[0];
}

static uint32_t connect_sm(Test_Env *env) {
  CHECK(connect_port(env, "sm:") == HLE_RESULT_SUCCESS);
  const uint32_t handle = (uint32_t)env->regs->x[1];
  CHECK(handle != HANDLE_INVALID && handle != PROCESS_MAIN_THREAD_HANDLE);
  return handle;
}

/* Puts `buf` in the caller's TLS command buffer and sends it. */
static uint32_t send_buffer(Test_Env *env, uint32_t handle, const uint8_t *buf) {
  CHECK_OK(vmm_write_block(env->emu.vmm, env->emu.process.main_thread_tls_gva, buf,
                           TLS_IPC_COMMAND_BUFFER_BYTES));
  env->regs->x[0] = handle;
  svc(env, SVC_SEND_SYNC_REQUEST);
  return (uint32_t)env->regs->x[0];
}

static uint32_t send_fixture(Test_Env *env, uint32_t handle, const Fixture_IPC_Message *message) {
  uint8_t buf[TLS_IPC_COMMAND_BUFFER_BYTES];
  fixture_ipc_load(buf, message);
  return send_buffer(env, handle, buf);
}

static void read_tls(Test_Env *env, uint8_t *out) {
  CHECK_OK(vmm_read_block(env->emu.vmm, env->emu.process.main_thread_tls_gva, out,
                          TLS_IPC_COMMAND_BUFFER_BYTES));
}

static Fixture_Libnx_Response read_response(Test_Env *env) {
  uint8_t buf[TLS_IPC_COMMAND_BUFFER_BYTES];
  read_tls(env, buf);
  Fixture_Libnx_Response view;
  CHECK(fixture_libnx_read_response(buf, &view));
  return view;
}

static uint32_t close_handle(Test_Env *env, uint32_t handle) {
  env->regs->x[0] = handle;
  svc(env, SVC_CLOSE_HANDLE);
  return (uint32_t)env->regs->x[0];
}

static const Service_Interface k_fake_fsp_interface = {
    .name = "fsp-srv", .commands = NULL, .command_count = 0};
static int g_fake_instance_marker;

/* --- ConnectToNamedPort --- */

static void test_connect_to_named_port(Test_Env *env) {
  const uint32_t sm_handle = connect_sm(env);
  CHECK(close_handle(env, sm_handle) == HLE_RESULT_SUCCESS);

  /* libnx's smInitialize retries exactly on the kernel's NotFound. */
  CHECK(connect_port(env, "xx:") == EXPECT_KERNEL_NOT_FOUND);

  /* No NUL within 11 characters + NUL. */
  CHECK(connect_port(env, "abcdefghijkl") == EXPECT_KERNEL_OUT_OF_RANGE);

  env->regs->x[1] = 0; /* unmapped */
  svc(env, SVC_CONNECT_TO_NAMED_PORT);
  CHECK(env->regs->x[0] == EXPECT_KERNEL_INVALID_ADDRESS);

  /* A valid name ending right before an unmapped page: the read stops at
   * the NUL instead of reading a fixed 11 bytes into the hole. The main
   * thread stack's top is the end of a mapping. */
  const uint64_t stack_end = env->emu.process.main_thread_stack.base + STACK_BYTES;
  uint8_t probe;
  CHECK(!error_is_ok(vmm_read_block(env->emu.vmm, stack_end, &probe, 1)));
  CHECK_OK(vmm_write_block(env->emu.vmm, stack_end - 4u, "sm:", 4));
  env->regs->x[1] = stack_end - 4u;
  svc(env, SVC_CONNECT_TO_NAMED_PORT);
  CHECK(env->regs->x[0] == HLE_RESULT_SUCCESS);
  CHECK(close_handle(env, (uint32_t)env->regs->x[1]) == HLE_RESULT_SUCCESS);

  /* A full table is OutOfSessions. */
  uint32_t handles[IPC_MAX_SESSIONS];
  for (uint32_t i = 0; i < IPC_MAX_SESSIONS; i++) handles[i] = connect_sm(env);
  CHECK(connect_port(env, "sm:") == EXPECT_KERNEL_OUT_OF_SESSIONS);
  for (uint32_t i = 0; i < IPC_MAX_SESSIONS; i++) CHECK(close_handle(env, handles[i]) == 0);
  CHECK(sessions_in_use(&env->emu) == 0);
}

/* --- SendSyncRequest with libnx's own messages --- */

static void test_libnx_sm_session(Test_Env *env) {
  const uint32_t sm_handle = connect_sm(env);

  /* RegisterClient (explicit stub, sm.h). */
  CHECK(send_fixture(env, sm_handle, &k_fixture_register_client) == HLE_RESULT_SUCCESS);
  Fixture_Libnx_Response view = read_response(env);
  CHECK(view.result == HLE_RESULT_SUCCESS);
  CHECK(view.num_move_handles == 0);

  /* GetServiceHandle, registered name: one move handle that resolves to
   * the registered interface/instance. */
  uint8_t fsp_name[SM_SERVICE_NAME_BYTES] = {'f', 's', 'p', '-', 's', 'r', 'v', 0};
  CHECK_OK(sm_register_service(&env->emu.sm, fsp_name, &k_fake_fsp_interface,
                               &g_fake_instance_marker));
  CHECK(send_fixture(env, sm_handle, &k_fixture_get_service_fsp) == HLE_RESULT_SUCCESS);
  view = read_response(env);
  CHECK(view.result == HLE_RESULT_SUCCESS);
  CHECK(view.num_move_handles == 1);
  const uint32_t fsp_handle = view.move_handles[0];
  IPC_Session *fsp_session = session_of(env, fsp_handle);
  CHECK(fsp_session != NULL);
  CHECK(fsp_session->object.interface == &k_fake_fsp_interface);
  CHECK(fsp_session->object.instance == &g_fake_instance_marker);

  /* A command the session's interface lacks: NotImplemented in the CMIF
   * Result; SendSyncRequest itself succeeded (the message was delivered). */
  CHECK(send_fixture(env, fsp_handle, &k_fixture_register_client) == HLE_RESULT_SUCCESS);
  CHECK(read_response(env).result == EXPECT_KERNEL_NOT_IMPLEMENTED);

  /* libnx's serviceClose: Close, then CloseHandle. Close writes nothing
   * back and leaves the handle open; later requests see the closed
   * server end. */
  uint8_t before[TLS_IPC_COMMAND_BUFFER_BYTES];
  fixture_ipc_load(before, &k_fixture_close);
  CHECK(send_buffer(env, fsp_handle, before) == HLE_RESULT_SUCCESS);
  uint8_t after[TLS_IPC_COMMAND_BUFFER_BYTES];
  read_tls(env, after);
  CHECK(memcmp(before, after, sizeof(before)) == 0);
  CHECK(session_of(env, fsp_handle) != NULL);
  CHECK(send_fixture(env, fsp_handle, &k_fixture_get_service_fsp) ==
        EXPECT_KERNEL_CONNECTION_CLOSED);
  CHECK(close_handle(env, fsp_handle) == HLE_RESULT_SUCCESS);
  CHECK(session_of(env, fsp_handle) == NULL);
  CHECK(close_handle(env, fsp_handle) == EXPECT_KERNEL_INVALID_HANDLE);

  /* GetServiceHandle, unregistered name: the service's failure is in the
   * CMIF Result, not the SVC's. */
  uint8_t buf[TLS_IPC_COMMAND_BUFFER_BYTES];
  fixture_ipc_load(buf, &k_fixture_get_service_fsp);
  memcpy(buf + FIXTURE_GET_SERVICE_DATA_OFFSET, "nope-srv", SM_SERVICE_NAME_BYTES);
  CHECK(send_buffer(env, sm_handle, buf) == HLE_RESULT_SUCCESS);
  view = read_response(env);
  CHECK(view.result == EXPECT_SM_NOT_REGISTERED);
  CHECK(view.num_move_handles == 0);

  /* An sm: command Voland does not implement (RegisterService, sm.h). */
  fixture_ipc_load(buf, &k_fixture_get_service_fsp);
  const uint32_t register_service = 2;
  memcpy(buf + FIXTURE_GET_SERVICE_DATA_OFFSET - IPC_CMIF_HEADER_BYTES + IPC_CMIF_COMMAND_ID_OFFSET,
         &register_service, sizeof(register_service));
  CHECK(send_buffer(env, sm_handle, buf) == HLE_RESULT_SUCCESS);
  CHECK(read_response(env).result == EXPECT_KERNEL_NOT_IMPLEMENTED);

  /* TIPC is deferred: rejected at the SVC, session still usable. */
  CHECK(send_fixture(env, sm_handle, &k_fixture_tipc_register_client) ==
        EXPECT_KERNEL_NOT_IMPLEMENTED);
  CHECK(send_fixture(env, sm_handle, &k_fixture_register_client) == HLE_RESULT_SUCCESS);

  /* Invalid handle. */
  CHECK(send_fixture(env, 0xFFFFu, &k_fixture_register_client) == EXPECT_KERNEL_INVALID_HANDLE);

  CHECK(close_handle(env, sm_handle) == HLE_RESULT_SUCCESS);
  CHECK(sessions_in_use(&env->emu) == 0);
}

/* --- No leaked sessions on failure paths --- */

static void test_out_object_without_free_slot(Test_Env *env) {
  /* Every slot taken, the last by the sm: session doing the lookup: the
   * out object cannot get a handle, and nothing stays allocated for it. */
  uint32_t handles[IPC_MAX_SESSIONS];
  for (uint32_t i = 0; i < IPC_MAX_SESSIONS; i++) handles[i] = connect_sm(env);
  CHECK(send_fixture(env, handles[0], &k_fixture_get_service_fsp) ==
        EXPECT_KERNEL_OUT_OF_SESSIONS);
  CHECK(sessions_in_use(&env->emu) == IPC_MAX_SESSIONS);
  for (uint32_t i = 0; i < IPC_MAX_SESSIONS; i++) CHECK(close_handle(env, handles[i]) == 0);
}

static void test_write_back_fault_closes_new_session(Test_Env *env) {
  /* The request is read from TLS, the lookup opens a session for the out
   * handle, and writing the response back faults: the guest never sees
   * that handle, so its session must be closed again. */
  const uint32_t sm_handle = connect_sm(env);
  uint8_t buf[TLS_IPC_COMMAND_BUFFER_BYTES];
  fixture_ipc_load(buf, &k_fixture_get_service_fsp);
  CHECK_OK(vmm_write_block(env->emu.vmm, env->emu.process.main_thread_tls_gva, buf, sizeof(buf)));

  const uint64_t tls_page = env->emu.process.main_thread_tls_gva & ~(uint64_t)(PAGE - 1u);
  CHECK_OK(vmm_reprotect(env->emu.vmm, tls_page, PAGE, VMM_PERM_R));
  env->regs->x[0] = sm_handle;
  svc(env, SVC_SEND_SYNC_REQUEST);
  CHECK(env->regs->x[0] == EXPECT_KERNEL_INVALID_ADDRESS);
  CHECK(sessions_in_use(&env->emu) == 1); /* only the sm: session */
  CHECK_OK(vmm_reprotect(env->emu.vmm, tls_page, PAGE, VMM_PERM_RW));

  CHECK(close_handle(env, sm_handle) == HLE_RESULT_SUCCESS);
}

/* v3.49: a full handle table is OutOfHandles, and the session the
 * handle was for does not stay allocated - for ConnectToNamedPort and for
 * a response's out object alike. Leaves the table full: reload after. */
static void test_full_handle_table(Test_Env *env) {
  const uint32_t sm_handle = connect_sm(env);
  uint32_t filler = 0;
  while (error_is_ok(handle_table_add(&env->emu.hle.handles, KERNEL_OBJECT_THREAD, 0, &filler))) {
  }
  CHECK(connect_port(env, "sm:") == EXPECT_KERNEL_OUT_OF_HANDLES);
  CHECK(sessions_in_use(&env->emu) == 1);
  CHECK(send_fixture(env, sm_handle, &k_fixture_get_service_fsp) == EXPECT_KERNEL_OUT_OF_HANDLES);
  CHECK(sessions_in_use(&env->emu) == 1);
}

/* v3.49: the command buffer is the calling thread's TLS block, not the
 * main thread's. */
static void test_request_from_another_thread(Test_Env *env) {
  const uint32_t sm_handle = connect_sm(env);
  env->regs->x[1] = 0x1000000; /* entry: never run here */
  env->regs->x[2] = 0;
  env->regs->x[3] = env->emu.process.main_thread_stack.base + STACK_BYTES;
  env->regs->x[4] = 40;
  env->regs->x[5] = 0;
  svc(env, 0x08u /* CreateThread */);
  CHECK(env->regs->x[0] == HLE_RESULT_SUCCESS);
  uint32_t slot = 0;
  CHECK(handle_table_get(&env->emu.hle.handles, (uint32_t)env->regs->x[1], KERNEL_OBJECT_THREAD,
                         NULL, &slot));
  Guest_Thread *worker = thread_pool_get(&env->emu.threads, slot);
  CHECK(worker != NULL && worker->tls_gva != env->emu.process.main_thread_tls_gva);

  uint8_t main_before[TLS_IPC_COMMAND_BUFFER_BYTES];
  memset(main_before, 0xEE, sizeof(main_before));
  CHECK_OK(vmm_write_block(env->emu.vmm, env->emu.process.main_thread_tls_gva, main_before,
                           sizeof(main_before)));
  uint8_t buf[TLS_IPC_COMMAND_BUFFER_BYTES];
  fixture_ipc_load(buf, &k_fixture_get_service_fsp);
  CHECK_OK(vmm_write_block(env->emu.vmm, worker->tls_gva, buf, sizeof(buf)));

  CPU_Register_File *worker_regs = env->emu.cpu_backend->get_register_file(worker->cpu_state);
  worker_regs->x[0] = sm_handle;
  env->emu.scheduler.current = worker;
  hle_on_svc(worker->cpu_state, SVC_SEND_SYNC_REQUEST, &env->emu.hle);
  env->emu.scheduler.current = NULL;
  CHECK(worker_regs->x[0] == HLE_RESULT_SUCCESS);

  CHECK_OK(vmm_read_block(env->emu.vmm, worker->tls_gva, buf, sizeof(buf)));
  Fixture_Libnx_Response view;
  CHECK(fixture_libnx_read_response(buf, &view));
  CHECK(view.result == HLE_RESULT_SUCCESS && view.num_move_handles == 1);
  uint8_t main_after[TLS_IPC_COMMAND_BUFFER_BYTES];
  read_tls(env, main_after);
  CHECK(memcmp(main_before, main_after, sizeof(main_after)) == 0);
}


/* --- A test-only service reached through sm: (IPC-1) ---
 *
 * Requests with buffers and handles are built here from libnx's hipc.h
 * layout (hipcMakeRequest / cmifMakeRequest), written out field by field:
 * nothing reuses ipc.c's reading of the format. */

#define HIPC_TYPE_REQUEST 4u
#define HIPC_TYPE_CONTROL 5u
#define HIPC_NUM_X_SHIFT 16u
#define HIPC_NUM_A_SHIFT 20u
#define HIPC_NUM_B_SHIFT 24u
#define HIPC_NUM_W_SHIFT 28u
#define HIPC_RECV_MODE_SHIFT 10u
#define HIPC_HAS_SPECIAL 0x80000000u
#define HIPC_SPECIAL_COPY_SHIFT 1u
#define HIPC_SPECIAL_MOVE_SHIFT 5u
#define CMIF_IN_MAGIC 0x49434653u /* "SFCI" */
#define TEST_MAX_BUFFERS 4u
#define TEST_MAX_HANDLES 4u
#define TEST_MAX_WORDS 4u

typedef struct Test_Buffer {
  uint64_t address;
  uint64_t size;
} Test_Buffer;

typedef struct Test_Request {
  uint32_t command;
  bool send_pid;
  uint64_t pid_slot; /* what the guest leaves in the pid slot */
  uint32_t copies[TEST_MAX_HANDLES];
  uint32_t copy_count;
  uint32_t moves[TEST_MAX_HANDLES];
  uint32_t move_count;
  Test_Buffer x[TEST_MAX_BUFFERS], a[TEST_MAX_BUFFERS], b[TEST_MAX_BUFFERS], c[TEST_MAX_BUFFERS];
  uint32_t x_count, a_count, b_count, c_count;
  uint32_t words[TEST_MAX_WORDS];
  uint32_t word_count;
  /* v3.53: a Control request, or a domain request to `object_id` (libnx's
   * cmifMakeRequest with object_id set; `domain_close` is
   * cmifMakeCloseRequest's domain form) naming `in_objects`. */
  bool control;
  uint32_t object_id;
  bool domain_close;
  uint32_t in_objects[TEST_MAX_HANDLES];
  uint32_t in_object_count;
} Test_Request;

static uint32_t put(uint8_t *buf, uint32_t at, uint32_t value) {
  memcpy(buf + at, &value, sizeof(value));
  return at + 4u;
}

static uint32_t put_buffer(uint8_t *buf, uint32_t at, Test_Buffer b) {
  at = put(buf, at, (uint32_t)b.size);
  at = put(buf, at, (uint32_t)b.address);
  /* mode 0; address 57:36 at bit 2, size 35:32 at bit 24, address 35:32 at bit 28 */
  return put(buf, at, (uint32_t)(((b.address >> 36) & 0x3FFFFFu) << 2) |
                          (uint32_t)(((b.size >> 32) & 0xFu) << 24) |
                          (uint32_t)(((b.address >> 32) & 0xFu) << 28));
}

static void build(uint8_t *buf, const Test_Request *r) {
  memset(buf, 0, TLS_IPC_COMMAND_BUFFER_BYTES);
  const bool special = r->send_pid || r->copy_count != 0 || r->move_count != 0;
  uint32_t at = 8;
  if (special) {
    at = put(buf, at, (r->send_pid ? 1u : 0u) | (r->copy_count << HIPC_SPECIAL_COPY_SHIFT) |
                          (r->move_count << HIPC_SPECIAL_MOVE_SHIFT));
    if (r->send_pid) {
      at = put(buf, at, (uint32_t)r->pid_slot);
      at = put(buf, at, (uint32_t)(r->pid_slot >> 32));
    }
    for (uint32_t i = 0; i < r->copy_count; i++) at = put(buf, at, r->copies[i]);
    for (uint32_t i = 0; i < r->move_count; i++) at = put(buf, at, r->moves[i]);
  }
  for (uint32_t i = 0; i < r->x_count; i++) {
    /* index (i) 5:0, address 41:36 at 6, address 35:32 at 12, size at 16 */
    at = put(buf, at, i | (uint32_t)(((r->x[i].address >> 36) & 0x3Fu) << 6) |
                          (uint32_t)(((r->x[i].address >> 32) & 0xFu) << 12) |
                          (uint32_t)(r->x[i].size << 16));
    at = put(buf, at, (uint32_t)r->x[i].address);
  }
  for (uint32_t i = 0; i < r->a_count; i++) at = put_buffer(buf, at, r->a[i]);
  for (uint32_t i = 0; i < r->b_count; i++) at = put_buffer(buf, at, r->b[i]);
  const uint32_t data_words_at = at;
  uint32_t data = (at + 15u) & ~15u;
  const bool domain = r->object_id != 0;
  const uint32_t payload_size = 16u + r->word_count * 4u; /* CmifInHeader + data */
  if (domain) {
    /* CmifDomainInHeader: type, num_in_objects, data_size; object_id;
     * padding; token. A domain Close carries nothing after it. */
    data = put(buf, data, (r->domain_close ? 2u : 1u) | (r->in_object_count << 8) |
                              ((r->domain_close ? 0u : payload_size) << 16));
    data = put(buf, data, r->object_id);
    data = put(buf, data, 0);
    data = put(buf, data, 0);
  }
  if (!r->domain_close) {
    data = put(buf, data, CMIF_IN_MAGIC);
    data = put(buf, data, 0);
    data = put(buf, data, r->command);
    data = put(buf, data, 0);
    for (uint32_t i = 0; i < r->word_count; i++) data = put(buf, data, r->words[i]);
    for (uint32_t i = 0; i < r->in_object_count; i++) data = put(buf, data, r->in_objects[i]);
  }
  /* libnx sizes the raw data as 16 bytes of padding + the domain header
   * and input objects + header + payload (a domain Close: padding and the
   * domain header only). */
  const uint32_t num_data_words =
      r->domain_close ? (16u + 16u) / 4u
                      : (16u + (domain ? 16u + r->in_object_count * 4u : 0u) + payload_size + 3u) / 4u;
  uint32_t recv = data_words_at + num_data_words * 4u;
  for (uint32_t i = 0; i < r->c_count; i++) {
    recv = put(buf, recv, (uint32_t)r->c[i].address);
    recv = put(buf, recv, (uint32_t)((r->c[i].address >> 32) & 0xFFFFu) |
                              (uint32_t)(r->c[i].size << 16));
  }
  put(buf, 0, (r->control ? HIPC_TYPE_CONTROL : HIPC_TYPE_REQUEST) | (r->x_count << HIPC_NUM_X_SHIFT) |
                  (r->a_count << HIPC_NUM_A_SHIFT) | (r->b_count << HIPC_NUM_B_SHIFT));
  put(buf, 4, num_data_words | ((r->c_count != 0 ? r->c_count + 2u : 0u) << HIPC_RECV_MODE_SHIFT) |
                  (special ? HIPC_HAS_SPECIAL : 0u));
}

static uint32_t send_request(Test_Env *env, uint32_t handle, const Test_Request *r) {
  uint8_t buf[TLS_IPC_COMMAND_BUFFER_BYTES];
  build(buf, r);
  return send_buffer(env, handle, buf);
}

static uint32_t payload_word(Test_Env *env, const Fixture_Libnx_Response *view, uint32_t index) {
  uint8_t buf[TLS_IPC_COMMAND_BUFFER_BYTES];
  read_tls(env, buf);
  uint32_t word;
  memcpy(&word, buf + view->payload_offset + index * 4u, sizeof(word));
  return word;
}

enum {
  TEST_CMD_ECHO = 0,       /* A[0] -> B[0]; out: bytes copied */
  TEST_CMD_FILL_C = 1,     /* fills C[0] with 0xC5; X[0]'s first byte back */
  TEST_CMD_OPEN_SUB = 2,   /* out: two sub-service objects */
  TEST_CMD_GET_EVENT = 3,  /* out: copy of the held event's readable half */
  TEST_CMD_TAKE = 4,       /* records the handles and pid it was given */
  TEST_CMD_MIXED = 5,      /* out: two copies of the event's readable half, one object */
};

#define TEST_ECHO_MAX 0x100u
#define TEST_FILL_BYTE 0xC5u

typedef struct Test_Service_State {
  uint32_t event_slot;
  uint64_t pid;
  bool had_pid;
  uint32_t copies[TEST_MAX_HANDLES];
  uint32_t copy_count;
  uint32_t moves[TEST_MAX_HANDLES];
  uint32_t move_count;
  uint32_t sub_opened;
  Service_Object in_objects[TEST_MAX_HANDLES];
  uint32_t in_object_count;
} Test_Service_State;

static Test_Service_State g_test_service;
#define TEST_SUB_MARKER 0x5B5B5B5Bu
static HLE_Service_Result test_sub_who(Service_Object *self, const IPC_Request *req,
                                      IPC_Response *res) {
  (void)self;
  (void)req;
  const uint32_t marker = TEST_SUB_MARKER;
  CHECK(ipc_response_add_data(res, &marker, sizeof(marker)));
  return HLE_RESULT_SUCCESS;
}
static const Service_Command k_test_sub_commands[] = {{0, test_sub_who, "WhoAmI"}};
static const Service_Interface k_test_sub_interface = {
    .name = "test-sub", .commands = k_test_sub_commands, .command_count = 1};

static HLE_Service_Result test_echo(Service_Object *self, const IPC_Request *req,
                                    IPC_Response *res) {
  (void)self;
  if (req->a_count != 1 || req->b_count != 1 || req->a_buffers[0].size > TEST_ECHO_MAX ||
      req->b_buffers[0].size < req->a_buffers[0].size) {
    return HLE_RESULT_INVALID_SIZE;
  }
  uint8_t bytes[TEST_ECHO_MAX];
  const uint64_t size = req->a_buffers[0].size;
  HLE_Service_Result r = ipc_buffer_read(req, &req->a_buffers[0], 0, bytes, size);
  if (r != HLE_RESULT_SUCCESS) return r;
  r = ipc_buffer_write(req, &req->b_buffers[0], 0, bytes, size);
  if (r != HLE_RESULT_SUCCESS) return r;
  const uint32_t copied = (uint32_t)size;
  CHECK(ipc_response_add_data(res, &copied, sizeof(copied)));
  return HLE_RESULT_SUCCESS;
}

static HLE_Service_Result test_fill_c(Service_Object *self, const IPC_Request *req,
                                      IPC_Response *res) {
  (void)self;
  if (req->c_count != 1 || req->x_count != 1 || req->c_buffers[0].size > TEST_ECHO_MAX) {
    return HLE_RESULT_INVALID_SIZE;
  }
  uint8_t bytes[TEST_ECHO_MAX];
  memset(bytes, TEST_FILL_BYTE, sizeof(bytes));
  HLE_Service_Result r = ipc_buffer_write(req, &req->c_buffers[0], 0, bytes, req->c_buffers[0].size);
  if (r != HLE_RESULT_SUCCESS) return r;
  uint8_t first = 0;
  r = ipc_buffer_read(req, &req->x_buffers[0], 0, &first, 1);
  if (r != HLE_RESULT_SUCCESS) return r;
  const uint32_t word = first;
  CHECK(ipc_response_add_data(res, &word, sizeof(word)));
  /* Reaching past the buffer is refused, whatever lies beyond it. */
  CHECK(ipc_buffer_read(req, &req->x_buffers[0], req->x_buffers[0].size, &first, 1) ==
        EXPECT_KERNEL_INVALID_MEMORY);
  return HLE_RESULT_SUCCESS;
}

static HLE_Service_Result test_open_sub(Service_Object *self, const IPC_Request *req,
                                        IPC_Response *res) {
  (void)self;
  (void)req;
  for (uint32_t i = 0; i < 2; i++) {
    CHECK(ipc_response_add_move_object(
        res, (Service_Object){.interface = &k_test_sub_interface, .instance = &g_test_service}));
  }
  g_test_service.sub_opened++;
  return HLE_RESULT_SUCCESS;
}

static HLE_Service_Result test_get_event(Service_Object *self, const IPC_Request *req,
                                         IPC_Response *res) {
  (void)self;
  (void)req;
  CHECK(ipc_response_add_copy_handle(res, KERNEL_OBJECT_READABLE_EVENT, g_test_service.event_slot));
  return HLE_RESULT_SUCCESS;
}

static HLE_Service_Result test_mixed(Service_Object *self, const IPC_Request *req,
                                     IPC_Response *res) {
  for (uint32_t i = 0; i < 2; i++) {
    CHECK(ipc_response_add_copy_handle(res, KERNEL_OBJECT_READABLE_EVENT, g_test_service.event_slot));
  }
  return test_open_sub(self, req, res) == HLE_RESULT_SUCCESS && res->out_object_count == 2
             ? HLE_RESULT_SUCCESS
             : HLE_RESULT_INVALID_SIZE;
}

static HLE_Service_Result test_take(Service_Object *self, const IPC_Request *req,
                                    IPC_Response *res) {
  (void)self;
  (void)res;
  g_test_service.had_pid = req->has_pid;
  g_test_service.pid = req->pid;
  g_test_service.copy_count = req->copy_handle_count;
  g_test_service.move_count = req->move_handle_count;
  g_test_service.in_object_count = req->in_object_count;
  for (uint32_t i = 0; i < req->in_object_count && i < TEST_MAX_HANDLES; i++) {
    g_test_service.in_objects[i] = req->in_objects[i];
  }
  for (uint32_t i = 0; i < req->copy_handle_count && i < TEST_MAX_HANDLES; i++) {
    g_test_service.copies[i] = req->copy_handles[i];
  }
  for (uint32_t i = 0; i < req->move_handle_count && i < TEST_MAX_HANDLES; i++) {
    g_test_service.moves[i] = req->move_handles[i];
  }
  return HLE_RESULT_SUCCESS;
}

static const Service_Command k_test_commands[] = {
    {TEST_CMD_ECHO, test_echo, "Echo"},
    {TEST_CMD_FILL_C, test_fill_c, "FillC"},
    {TEST_CMD_OPEN_SUB, test_open_sub, "OpenSub"},
    {TEST_CMD_GET_EVENT, test_get_event, "GetEvent"},
    {TEST_CMD_TAKE, test_take, "Take"},
    {TEST_CMD_MIXED, test_mixed, "Mixed"},
};
#define TEST_POINTER_BUFFER_SIZE 0x500u
static const Service_Interface k_test_interface = {
    .name = "test-ipc", .commands = k_test_commands,
    .command_count = sizeof(k_test_commands) / sizeof(k_test_commands[0]),
    .pointer_buffer_size = TEST_POINTER_BUFFER_SIZE};

/* Registers test-ipc (once per program) and opens a session to it. */
static uint32_t open_test_service(Test_Env *env) {
  const uint8_t name[SM_SERVICE_NAME_BYTES] = {'t', 'e', 's', 't', '-', 'i', 'p', 'c'};
  bool registered = false;
  for (uint32_t i = 0; i < env->emu.sm.registration_count; i++) {
    registered |= memcmp(env->emu.sm.registrations[i].name, name, sizeof(name)) == 0;
  }
  if (!registered) CHECK_OK(sm_register_service(&env->emu.sm, name, &k_test_interface, NULL));
  const uint32_t sm_handle = connect_sm(env);
  uint8_t buf[TLS_IPC_COMMAND_BUFFER_BYTES];
  fixture_ipc_load(buf, &k_fixture_get_service_fsp);
  memcpy(buf + FIXTURE_GET_SERVICE_DATA_OFFSET, name, sizeof(name));
  CHECK(send_buffer(env, sm_handle, buf) == HLE_RESULT_SUCCESS);
  const Fixture_Libnx_Response view = read_response(env);
  CHECK(view.result == HLE_RESULT_SUCCESS && view.num_move_handles == 1);
  CHECK(close_handle(env, sm_handle) == HLE_RESULT_SUCCESS);
  return view.move_handles[0];
}

/* Two guest pages under the stack scratch area: the first RW, the second
 * reprotected by the tests that need it. */
static uint64_t data_page(Test_Env *env) { return env->scratch_gva + PAGE; }

static void test_buffers(Test_Env *env) {
  const uint32_t service = open_test_service(env);
  const uint64_t src = data_page(env);
  const uint64_t dst = src + 0x800u;
  uint8_t pattern[0x40];
  for (uint32_t i = 0; i < sizeof(pattern); i++) pattern[i] = (uint8_t)(0x30u + i);
  CHECK_OK(vmm_write_block(env->emu.vmm, src, pattern, sizeof(pattern)));
  uint8_t zeros[0x80] = {0};
  CHECK_OK(vmm_write_block(env->emu.vmm, dst, zeros, sizeof(zeros)));

  /* A -> B through the service, with a data word back. */
  Test_Request r = {.command = TEST_CMD_ECHO, .a_count = 1, .b_count = 1};
  r.a[0] = (Test_Buffer){src, sizeof(pattern)};
  r.b[0] = (Test_Buffer){dst, 0x80};
  CHECK(send_request(env, service, &r) == HLE_RESULT_SUCCESS);
  Fixture_Libnx_Response view = read_response(env);
  CHECK(view.result == HLE_RESULT_SUCCESS);
  CHECK(payload_word(env, &view, 0) == sizeof(pattern));
  uint8_t got[0x80];
  CHECK_OK(vmm_read_block(env->emu.vmm, dst, got, sizeof(got)));
  CHECK(memcmp(got, pattern, sizeof(pattern)) == 0);
  CHECK(got[sizeof(pattern)] == 0); /* nothing past what was copied */

  /* C receive list and X pointer. */
  uint8_t x_byte = 0x7Au;
  CHECK_OK(vmm_write_block(env->emu.vmm, src, &x_byte, 1));
  Test_Request f = {.command = TEST_CMD_FILL_C, .x_count = 1, .c_count = 1};
  f.x[0] = (Test_Buffer){src, 0x10};
  f.c[0] = (Test_Buffer){dst, 0x20};
  CHECK(send_request(env, service, &f) == HLE_RESULT_SUCCESS);
  view = read_response(env);
  CHECK(view.result == HLE_RESULT_SUCCESS);
  CHECK(payload_word(env, &view, 0) == 0x7Au);
  CHECK_OK(vmm_read_block(env->emu.vmm, dst, got, sizeof(got)));
  CHECK(got[0] == TEST_FILL_BYTE && got[0x1F] == TEST_FILL_BYTE && got[0x20] != TEST_FILL_BYTE);

  /* The kernel refuses a request whose buffers the service could not
   * use, before the service runs: unmapped A, read-only B, read-only C,
   * and a buffer far past any mapping. Nothing is written. */
  const uint64_t ro_page = src + PAGE;
  CHECK_OK(vmm_reprotect(env->emu.vmm, ro_page, PAGE, VMM_PERM_R));
  uint8_t tls_before[TLS_IPC_COMMAND_BUFFER_BYTES];
  Test_Request bad = r;
  bad.a[0] = (Test_Buffer){0x10ull, 0x10};
  CHECK(send_request(env, service, &bad) == EXPECT_KERNEL_INVALID_MEMORY);
  bad = r;
  bad.b[0] = (Test_Buffer){ro_page, 0x80};
  build(tls_before, &bad);
  CHECK(send_request(env, service, &bad) == EXPECT_KERNEL_INVALID_MEMORY);
  uint8_t tls_after[TLS_IPC_COMMAND_BUFFER_BYTES];
  read_tls(env, tls_after);
  CHECK(memcmp(tls_after, tls_before, sizeof(tls_after)) == 0); /* no response written */
  bad = r;
  bad.b[0] = (Test_Buffer){ro_page - 0x40u, 0x80}; /* last half on the read-only page */
  CHECK(send_request(env, service, &bad) == EXPECT_KERNEL_INVALID_MEMORY);
  Test_Request bad_c = f;
  bad_c.c[0] = (Test_Buffer){ro_page, 0x20};
  CHECK(send_request(env, service, &bad_c) == EXPECT_KERNEL_INVALID_MEMORY);
  bad = r;
  bad.a[0] = (Test_Buffer){0x3FFFFFFFFFFFF000ull, 0xFFFFFFFFFull};
  CHECK(send_request(env, service, &bad) == EXPECT_KERNEL_INVALID_MEMORY);
  /* A read-only A buffer is fine; so is an empty B anywhere. */
  bad = r;
  bad.a[0] = (Test_Buffer){ro_page, 0x10};
  bad.b[0] = (Test_Buffer){dst, 0x10};
  CHECK(send_request(env, service, &bad) == HLE_RESULT_SUCCESS);
  CHECK(read_response(env).result == HLE_RESULT_SUCCESS);
  bad.a[0] = (Test_Buffer){0, 0};
  bad.b[0] = (Test_Buffer){0, 0};
  CHECK(send_request(env, service, &bad) == HLE_RESULT_SUCCESS);
  CHECK(read_response(env).result == HLE_RESULT_SUCCESS);
  CHECK_OK(vmm_reprotect(env->emu.vmm, ro_page, PAGE, VMM_PERM_RW));

  CHECK(close_handle(env, service) == HLE_RESULT_SUCCESS);
}

static void test_handles_and_pid(Test_Env *env) {
  const uint32_t service = open_test_service(env);
  const uint32_t sessions_before = sessions_in_use(&env->emu);

  /* The pid is the kernel's: whatever the guest left in the slot. */
  Test_Request t = {.command = TEST_CMD_TAKE, .send_pid = true, .pid_slot = 0xDEADBEEFCAFEull};
  CHECK(send_request(env, service, &t) == HLE_RESULT_SUCCESS);
  CHECK(g_test_service.had_pid && g_test_service.pid == 0x51u);
  t.send_pid = false;
  CHECK(send_request(env, service, &t) == HLE_RESULT_SUCCESS);
  CHECK(!g_test_service.had_pid);

  /* Copy handles: pseudo-handles and live handles reach the service and
   * stay the guest's. Moved handles leave the guest's table. */
  const uint32_t kept = connect_sm(env);
  const uint32_t moved = connect_sm(env);
  t = (Test_Request){.command = TEST_CMD_TAKE, .copy_count = 2, .move_count = 1};
  t.copies[0] = HANDLE_PSEUDO_CURRENT_PROCESS;
  t.copies[1] = kept;
  t.moves[0] = moved;
  CHECK(send_request(env, service, &t) == HLE_RESULT_SUCCESS);
  CHECK(read_response(env).result == HLE_RESULT_SUCCESS);
  CHECK(g_test_service.copy_count == 2 && g_test_service.copies[0] == HANDLE_PSEUDO_CURRENT_PROCESS);
  CHECK(g_test_service.copies[1] == kept);
  CHECK(g_test_service.move_count == 1 && g_test_service.moves[0] == moved);
  CHECK(session_of(env, kept) != NULL);
  CHECK(session_of(env, moved) == NULL);
  CHECK(sessions_in_use(&env->emu) == sessions_before + 1u);
  CHECK(close_handle(env, moved) == EXPECT_KERNEL_INVALID_HANDLE);

  /* A stale handle, or a pseudo-handle moved, is refused before the
   * service runs, and nothing is closed. */
  g_test_service.copy_count = 99;
  t = (Test_Request){.command = TEST_CMD_TAKE, .copy_count = 1, .move_count = 1};
  t.copies[0] = moved; /* closed above */
  t.moves[0] = kept;
  CHECK(send_request(env, service, &t) == EXPECT_KERNEL_INVALID_HANDLE);
  t.copies[0] = kept;
  t.moves[0] = HANDLE_PSEUDO_CURRENT_THREAD;
  CHECK(send_request(env, service, &t) == EXPECT_KERNEL_INVALID_HANDLE);
  CHECK(g_test_service.copy_count == 99);
  CHECK(session_of(env, kept) != NULL);
  CHECK(close_handle(env, kept) == HLE_RESULT_SUCCESS);

  /* Copy handle out: the service keeps its own reference. */
  g_test_service.event_slot = event_pool_create(&env->emu.hle.events);
  CHECK(g_test_service.event_slot != EVENT_NO_SLOT);
  const Kernel_Event *event = event_pool_get(&env->emu.hle.events, g_test_service.event_slot);
  t = (Test_Request){.command = TEST_CMD_GET_EVENT};
  CHECK(send_request(env, service, &t) == HLE_RESULT_SUCCESS);
  Fixture_Libnx_Response view = read_response(env);
  CHECK(view.result == HLE_RESULT_SUCCESS && view.num_copy_handles == 1 && view.num_move_handles == 0);
  const uint32_t readable = view.copy_handles[0];
  uint32_t object = 0;
  CHECK(handle_table_get(&env->emu.hle.handles, readable, KERNEL_OBJECT_READABLE_EVENT, NULL, &object));
  CHECK(object == g_test_service.event_slot && event->readable_refs == 2);
  CHECK(close_handle(env, readable) == HLE_RESULT_SUCCESS);
  CHECK(event->readable_refs == 1 && event->writable_refs == 1);

  /* Two moved objects in one response. */
  t = (Test_Request){.command = TEST_CMD_OPEN_SUB};
  CHECK(send_request(env, service, &t) == HLE_RESULT_SUCCESS);
  view = read_response(env);
  CHECK(view.num_move_handles == 2 && view.move_handles[0] != view.move_handles[1]);
  for (uint32_t i = 0; i < 2; i++) {
    const IPC_Session *sub = session_of(env, view.move_handles[i]);
    CHECK(sub != NULL && sub->object.interface == &k_test_sub_interface);
    CHECK(close_handle(env, view.move_handles[i]) == HLE_RESULT_SUCCESS);
  }

  /* Out of handles partway: every handle this response opened is closed
   * again, copies and sessions alike, and the service's reference stays. */
  uint32_t filler = 0;
  uint32_t fillers[HANDLE_TABLE_CAPACITY];
  uint32_t filled = 0;
  while (error_is_ok(handle_table_add(&env->emu.hle.handles, KERNEL_OBJECT_THREAD, 0, &filler))) {
    fillers[filled++] = filler;
  }
  CHECK(handle_table_remove(&env->emu.hle.handles, fillers[--filled], NULL, NULL));
  const uint32_t sessions_now = sessions_in_use(&env->emu);
  t = (Test_Request){.command = TEST_CMD_OPEN_SUB};
  CHECK(send_request(env, service, &t) == EXPECT_KERNEL_OUT_OF_HANDLES);
  CHECK(sessions_in_use(&env->emu) == sessions_now);
  t = (Test_Request){.command = TEST_CMD_GET_EVENT};
  CHECK(send_request(env, service, &t) == HLE_RESULT_SUCCESS); /* the one free handle */
  view = read_response(env);
  CHECK(event->readable_refs == 2);
  CHECK(send_request(env, service, &t) == EXPECT_KERNEL_OUT_OF_HANDLES);
  CHECK(event->readable_refs == 2);
  CHECK(close_handle(env, view.copy_handles[0]) == HLE_RESULT_SUCCESS);
  CHECK(event->readable_refs == 1);

  /* Two copies and two objects: failing at the second copy (1 free),
   * the first object (2 free) or the second object (3 free) leaves
   * nothing behind; 4 free fits. */
  for (uint32_t free_handles = 1; free_handles <= 4; free_handles++) {
    /* One is free already: the copy just closed. */
    if (free_handles > 1) CHECK(handle_table_remove(&env->emu.hle.handles, fillers[--filled], NULL, NULL));
    const uint32_t sessions_then = sessions_in_use(&env->emu);
    t = (Test_Request){.command = TEST_CMD_MIXED};
    const uint32_t result = send_request(env, service, &t);
    if (free_handles < 4) {
      CHECK(result == EXPECT_KERNEL_OUT_OF_HANDLES);
      CHECK(event->readable_refs == 1 && sessions_in_use(&env->emu) == sessions_then);
      continue;
    }
    CHECK(result == HLE_RESULT_SUCCESS);
    view = read_response(env);
    CHECK(view.num_copy_handles == 2 && view.num_move_handles == 2 && event->readable_refs == 3);
    for (uint32_t i = 0; i < 2; i++) {
      CHECK(close_handle(env, view.copy_handles[i]) == HLE_RESULT_SUCCESS);
      CHECK(close_handle(env, view.move_handles[i]) == HLE_RESULT_SUCCESS);
    }
    CHECK(event->readable_refs == 1 && sessions_in_use(&env->emu) == sessions_then);
  }
  for (uint32_t i = 0; i < filled; i++) {
    CHECK(handle_table_remove(&env->emu.hle.handles, fillers[i], NULL, NULL));
  }
  CHECK(event_pool_release_half(&env->emu.hle.events, g_test_service.event_slot, true));
  CHECK(event_pool_release_half(&env->emu.hle.events, g_test_service.event_slot, false));
  CHECK(close_handle(env, service) == HLE_RESULT_SUCCESS);
}

/* The copy-out handle is rolled back too when the response cannot be
 * written back. */
static void test_write_back_fault_closes_copy_handle(Test_Env *env) {
  const uint32_t service = open_test_service(env);
  g_test_service.event_slot = event_pool_create(&env->emu.hle.events);
  const Kernel_Event *event = event_pool_get(&env->emu.hle.events, g_test_service.event_slot);
  uint8_t buf[TLS_IPC_COMMAND_BUFFER_BYTES];
  const Test_Request t = {.command = TEST_CMD_GET_EVENT};
  build(buf, &t);
  CHECK_OK(vmm_write_block(env->emu.vmm, env->emu.process.main_thread_tls_gva, buf, sizeof(buf)));
  const uint64_t tls_page = env->emu.process.main_thread_tls_gva & ~(uint64_t)(PAGE - 1u);
  CHECK_OK(vmm_reprotect(env->emu.vmm, tls_page, PAGE, VMM_PERM_R));
  env->regs->x[0] = service;
  svc(env, SVC_SEND_SYNC_REQUEST);
  CHECK(env->regs->x[0] == EXPECT_KERNEL_INVALID_ADDRESS);
  CHECK(event->readable_refs == 1);
  CHECK_OK(vmm_reprotect(env->emu.vmm, tls_page, PAGE, VMM_PERM_RW));
  CHECK(event_pool_release_half(&env->emu.hle.events, g_test_service.event_slot, true));
  CHECK(event_pool_release_half(&env->emu.hle.events, g_test_service.event_slot, false));
  CHECK(close_handle(env, service) == HLE_RESULT_SUCCESS);
}

/* --- Domains and Control messages (v3.53) --- */

static uint32_t domains_in_use(const Test_Env *env) {
  uint32_t count = 0;
  for (uint32_t i = 0; i < IPC_MAX_DOMAINS; i++) count += env->emu.hle.domains.in_use[i] ? 1u : 0u;
  return count;
}

static uint32_t live_objects(Test_Env *env, uint32_t domain) {
  uint32_t count = 0;
  for (uint32_t id = 1; id <= IPC_MAX_DOMAIN_OBJECTS; id++) {
    count += ipc_domain_object(&env->emu.hle.domains, domain, id) ? 1u : 0u;
  }
  return count;
}

static Fixture_Libnx_Response read_domain(Test_Env *env, uint32_t out_size, uint32_t *ids) {
  uint8_t buf[TLS_IPC_COMMAND_BUFFER_BYTES];
  read_tls(env, buf);
  Fixture_Libnx_Response view;
  CHECK(fixture_libnx_read_domain_response(buf, out_size, &view, ids));
  return view;
}

/* A Control request with up to one word of input; the plain response. */
static Fixture_Libnx_Response control(Test_Env *env, uint32_t handle, uint32_t id,
                                      const uint32_t *word) {
  Test_Request r = {.command = id, .control = true};
  if (word) {
    r.words[0] = *word;
    r.word_count = 1;
  }
  CHECK(send_request(env, handle, &r) == HLE_RESULT_SUCCESS);
  return read_response(env);
}

static void test_domains(Test_Env *env) {
  const uint32_t service = open_test_service(env);
  const uint32_t sessions_before = sessions_in_use(&env->emu);
  uint32_t ids[FIXTURE_MAX_HANDLES];

  /* QueryPointerBufferSize: the interface's value; 0 when unset. */
  Fixture_Libnx_Response view = control(env, service, 3, NULL);
  CHECK(view.result == HLE_RESULT_SUCCESS);
  CHECK((payload_word(env, &view, 0) & 0xFFFFu) == TEST_POINTER_BUFFER_SIZE);
  const uint32_t sm_handle = connect_sm(env);
  view = control(env, sm_handle, 3, NULL);
  CHECK(view.result == HLE_RESULT_SUCCESS && (payload_word(env, &view, 0) & 0xFFFFu) == 0);
  /* Not a domain yet: nothing to copy from. An unknown Control id. */
  const uint32_t one = 1;
  CHECK(control(env, service, 1, &one).result == EXPECT_SF_TARGET_NOT_FOUND);
  CHECK(control(env, service, 9, NULL).result == EXPECT_KERNEL_NOT_IMPLEMENTED);

  /* ConvertCurrentObjectToDomain: the session's object is id 1. */
  view = control(env, service, 0, NULL);
  CHECK(view.result == HLE_RESULT_SUCCESS && payload_word(env, &view, 0) == 1);
  const IPC_Session *session = session_of(env, service);
  CHECK(session->domain != IPC_NO_DOMAIN && domains_in_use(env) == 1);
  const uint32_t domain = session->domain;
  CHECK(control(env, service, 0, NULL).result == EXPECT_SF_NOT_SUPPORTED);
  CHECK(domains_in_use(env) == 1 && live_objects(env, domain) == 1);
  /* A domain session still answers Control, unwrapped. */
  view = control(env, service, 3, NULL);
  CHECK((payload_word(env, &view, 0) & 0xFFFFu) == TEST_POINTER_BUFFER_SIZE);

  /* Echo through object 1, with buffers. */
  const uint64_t src = data_page(env);
  const uint64_t dst = src + 0x800u;
  const uint8_t pattern[8] = {9, 8, 7, 6, 5, 4, 3, 2};
  CHECK_OK(vmm_write_block(env->emu.vmm, src, pattern, sizeof(pattern)));
  Test_Request r = {.command = TEST_CMD_ECHO, .object_id = 1, .a_count = 1, .b_count = 1};
  r.a[0] = (Test_Buffer){src, sizeof(pattern)};
  r.b[0] = (Test_Buffer){dst, 0x10};
  CHECK(send_request(env, service, &r) == HLE_RESULT_SUCCESS);
  view = read_domain(env, 4, ids);
  CHECK(view.result == HLE_RESULT_SUCCESS && view.num_out_objects == 0);
  CHECK(payload_word(env, &view, 0) == sizeof(pattern));
  uint8_t got[sizeof(pattern)];
  CHECK_OK(vmm_read_block(env->emu.vmm, dst, got, sizeof(got)));
  CHECK(memcmp(got, pattern, sizeof(got)) == 0);
  /* A plain request on a domain session does not parse. */
  r.object_id = 0;
  CHECK(send_request(env, service, &r) == EXPECT_KERNEL_NOT_IMPLEMENTED);

  /* Moved objects become ids in the domain, not sessions. */
  r = (Test_Request){.command = TEST_CMD_OPEN_SUB, .object_id = 1};
  CHECK(send_request(env, service, &r) == HLE_RESULT_SUCCESS);
  view = read_domain(env, 0, ids);
  CHECK(view.result == HLE_RESULT_SUCCESS && view.num_out_objects == 2 && view.num_move_handles == 0);
  CHECK(ids[0] == 2 && ids[1] == 3);
  CHECK(sessions_in_use(&env->emu) == sessions_before + 1u); /* + sm: */
  r = (Test_Request){.command = 0, .object_id = 2};
  CHECK(send_request(env, service, &r) == HLE_RESULT_SUCCESS);
  view = read_domain(env, 4, ids);
  CHECK(view.result == HLE_RESULT_SUCCESS && payload_word(env, &view, 0) == TEST_SUB_MARKER);

  /* Input objects reach the handler as service objects. */
  r = (Test_Request){.command = TEST_CMD_TAKE, .object_id = 1, .in_object_count = 2};
  r.in_objects[0] = 3;
  r.in_objects[1] = 1;
  g_test_service.in_object_count = 0;
  CHECK(send_request(env, service, &r) == HLE_RESULT_SUCCESS);
  CHECK(read_domain(env, 0, ids).result == HLE_RESULT_SUCCESS);
  CHECK(g_test_service.in_object_count == 2);
  CHECK(g_test_service.in_objects[0].interface == &k_test_sub_interface);
  CHECK(g_test_service.in_objects[1].interface == &k_test_interface);
  /* Unknown ids, as input or as target, never reach a handler. */
  g_test_service.in_object_count = 99;
  r.in_objects[1] = 9;
  CHECK(send_request(env, service, &r) == HLE_RESULT_SUCCESS);
  CHECK(read_domain(env, 0, ids).result == EXPECT_SF_TARGET_NOT_FOUND);
  CHECK(g_test_service.in_object_count == 99);
  r = (Test_Request){.command = 0, .object_id = 9};
  CHECK(send_request(env, service, &r) == HLE_RESULT_SUCCESS);
  CHECK(read_domain(env, 0, ids).result == EXPECT_SF_TARGET_NOT_FOUND);

  /* Domain Close frees one id. */
  r = (Test_Request){.object_id = 3, .domain_close = true};
  CHECK(send_request(env, service, &r) == HLE_RESULT_SUCCESS);
  CHECK(read_domain(env, 0, ids).result == HLE_RESULT_SUCCESS);
  CHECK(ipc_domain_object(&env->emu.hle.domains, domain, 3) == NULL);
  CHECK(ipc_domain_object(&env->emu.hle.domains, domain, 2) != NULL);
  CHECK(send_request(env, service, &r) == HLE_RESULT_SUCCESS);
  CHECK(read_domain(env, 0, ids).result == EXPECT_SF_TARGET_NOT_FOUND);

  /* Clones join the same domain; Ex's tag is ignored. */
  view = control(env, service, 2, NULL);
  CHECK(view.result == HLE_RESULT_SUCCESS && view.num_move_handles == 1);
  const uint32_t clone = view.move_handles[0];
  const uint32_t tag = 0x1234;
  view = control(env, service, 4, &tag);
  CHECK(view.result == HLE_RESULT_SUCCESS && view.num_move_handles == 1);
  const uint32_t clone_ex = view.move_handles[0];
  CHECK(session_of(env, clone)->domain == domain && session_of(env, clone_ex)->domain == domain);
  CHECK(env->emu.hle.domains.domains[domain].session_refs == 3);
  r = (Test_Request){.command = 0, .object_id = 2};
  CHECK(send_request(env, clone_ex, &r) == HLE_RESULT_SUCCESS);
  CHECK(read_domain(env, 4, ids).result == HLE_RESULT_SUCCESS);

  /* CopyFromCurrentDomain: a plain session to one object. */
  const uint32_t two = 2, nine = 9;
  view = control(env, clone, 1, &two);
  CHECK(view.result == HLE_RESULT_SUCCESS && view.num_move_handles == 1);
  const uint32_t copied = view.move_handles[0];
  const IPC_Session *copy_session = session_of(env, copied);
  CHECK(copy_session->domain == IPC_NO_DOMAIN && copy_session->object.interface == &k_test_sub_interface);
  r = (Test_Request){.command = 0};
  CHECK(send_request(env, copied, &r) == HLE_RESULT_SUCCESS);
  view = read_response(env);
  CHECK(view.result == HLE_RESULT_SUCCESS && payload_word(env, &view, 0) == TEST_SUB_MARKER);
  CHECK(control(env, clone, 1, &nine).result == EXPECT_SF_TARGET_NOT_FOUND);
  CHECK(close_handle(env, copied) == HLE_RESULT_SUCCESS);

  /* A full domain: the answer's objects all go, or none. */
  const uint32_t live = live_objects(env, domain);
  while (live_objects(env, domain) < IPC_MAX_DOMAIN_OBJECTS - 1u) {
    CHECK(ipc_domain_add_object(&env->emu.hle.domains, domain, (Service_Object){0}) != IPC_NO_OBJECT_ID);
  }
  r = (Test_Request){.command = TEST_CMD_OPEN_SUB, .object_id = 1};
  CHECK(send_request(env, service, &r) == HLE_RESULT_SUCCESS);
  view = read_domain(env, 0, ids);
  CHECK(view.result == EXPECT_SF_OUT_OF_DOMAIN_ENTRIES && view.num_out_objects == 0);
  CHECK(live_objects(env, domain) == IPC_MAX_DOMAIN_OBJECTS - 1u);
  for (uint32_t id = IPC_MAX_DOMAIN_OBJECTS; id > 0 && live_objects(env, domain) > live; id--) {
    if (id != 1 && id != 2) (void)ipc_domain_remove_object(&env->emu.hle.domains, domain, id);
  }
  CHECK(live_objects(env, domain) == live);

  /* The answer never reaches the guest: its ids go again. */
  const uint64_t tls_page = env->emu.process.main_thread_tls_gva & ~(uint64_t)(PAGE - 1u);
  uint8_t buf[TLS_IPC_COMMAND_BUFFER_BYTES];
  build(buf, &r);
  CHECK_OK(vmm_write_block(env->emu.vmm, env->emu.process.main_thread_tls_gva, buf, sizeof(buf)));
  CHECK_OK(vmm_reprotect(env->emu.vmm, tls_page, PAGE, VMM_PERM_R));
  env->regs->x[0] = service;
  svc(env, SVC_SEND_SYNC_REQUEST);
  CHECK(env->regs->x[0] == EXPECT_KERNEL_INVALID_ADDRESS);
  CHECK(live_objects(env, domain) == live);
  CHECK_OK(vmm_reprotect(env->emu.vmm, tls_page, PAGE, VMM_PERM_RW));

  /* A clone that cannot get a handle leaves no reference behind. */
  uint32_t fillers[HANDLE_TABLE_CAPACITY];
  uint32_t filled = 0;
  while (error_is_ok(handle_table_add(&env->emu.hle.handles, KERNEL_OBJECT_THREAD, 0, &fillers[filled]))) filled++;
  Test_Request clone_request = {.command = 2, .control = true};
  CHECK(send_request(env, service, &clone_request) == EXPECT_KERNEL_OUT_OF_HANDLES);
  CHECK(env->emu.hle.domains.domains[domain].session_refs == 3);
  for (uint32_t i = 0; i < filled; i++) CHECK(handle_table_remove(&env->emu.hle.handles, fillers[i], NULL, NULL));

  /* The domain lives while any session to it is open. */
  CHECK(close_handle(env, service) == HLE_RESULT_SUCCESS);
  CHECK(close_handle(env, clone_ex) == HLE_RESULT_SUCCESS);
  CHECK(domains_in_use(env) == 1);
  r = (Test_Request){.command = 0, .object_id = 2};
  CHECK(send_request(env, clone, &r) == HLE_RESULT_SUCCESS);
  CHECK(read_domain(env, 4, ids).result == HLE_RESULT_SUCCESS);
  CHECK(close_handle(env, clone) == HLE_RESULT_SUCCESS);
  CHECK(domains_in_use(env) == 0);
  CHECK(close_handle(env, sm_handle) == HLE_RESULT_SUCCESS);
}

/* Conversions that cannot complete leave the session as it was. */
static void test_conversion_rollback(Test_Env *env) {
  const uint32_t service = open_test_service(env);
  /* No free domain. */
  uint32_t taken[IPC_MAX_DOMAINS];
  for (uint32_t i = 0; i < IPC_MAX_DOMAINS; i++) taken[i] = ipc_domain_alloc(&env->emu.hle.domains);
  CHECK(taken[IPC_MAX_DOMAINS - 1] != IPC_NO_DOMAIN);
  CHECK(control(env, service, 0, NULL).result == EXPECT_SF_OUT_OF_DOMAIN_ENTRIES);
  CHECK(session_of(env, service)->domain == IPC_NO_DOMAIN);
  for (uint32_t i = 0; i < IPC_MAX_DOMAINS; i++) CHECK(ipc_domain_unref(&env->emu.hle.domains, taken[i]));
  /* The answer faults on its way back. */
  uint8_t buf[TLS_IPC_COMMAND_BUFFER_BYTES];
  const Test_Request convert = {.command = 0, .control = true};
  build(buf, &convert);
  CHECK_OK(vmm_write_block(env->emu.vmm, env->emu.process.main_thread_tls_gva, buf, sizeof(buf)));
  const uint64_t tls_page = env->emu.process.main_thread_tls_gva & ~(uint64_t)(PAGE - 1u);
  CHECK_OK(vmm_reprotect(env->emu.vmm, tls_page, PAGE, VMM_PERM_R));
  env->regs->x[0] = service;
  svc(env, SVC_SEND_SYNC_REQUEST);
  CHECK(env->regs->x[0] == EXPECT_KERNEL_INVALID_ADDRESS);
  CHECK(session_of(env, service)->domain == IPC_NO_DOMAIN && domains_in_use(env) == 0);
  CHECK_OK(vmm_reprotect(env->emu.vmm, tls_page, PAGE, VMM_PERM_RW));
  /* It still converts afterwards; unload frees the domain. */
  CHECK(control(env, service, 0, NULL).result == HLE_RESULT_SUCCESS);
  CHECK(domains_in_use(env) == 1);
}

/* --- Program lifecycle --- */

static void test_sessions_do_not_survive_unload(Test_Env *env, const Byte_Source *nca) {
  /* Program A leaves a session open; program B must not be able to use
   * it, and repeated cycles must not fill the table. */
  for (uint32_t cycle = 0; cycle < LOAD_CYCLES; cycle++) {
    const uint32_t leaked = connect_sm(env);
    emulator_unload_program(&env->emu);
    CHECK(sessions_in_use(&env->emu) == 0 && domains_in_use(env) == 0);
    load(env, nca);
    CHECK(send_fixture(env, leaked, &k_fixture_register_client) == EXPECT_KERNEL_INVALID_HANDLE);
  }
}

int main(void) {
  Fixture_Buffer nca_image = build_program_nca();
  const Byte_Source nca = byte_source_from_memory(nca_image.bytes, nca_image.size);

  Test_Env env;
  CHECK_OK(emulator_create(&env.emu));
  env.regs = env.emu.cpu_backend->get_register_file(env.emu.cpu_state);
  load(&env, &nca);

  test_connect_to_named_port(&env);
  test_libnx_sm_session(&env);
  test_out_object_without_free_slot(&env);
  test_write_back_fault_closes_new_session(&env);
  test_request_from_another_thread(&env);
  test_buffers(&env);
  test_handles_and_pid(&env);
  test_write_back_fault_closes_copy_handle(&env);
  test_domains(&env);
  test_conversion_rollback(&env);
  emulator_unload_program(&env.emu);
  CHECK(domains_in_use(&env) == 0); /* the converted session's domain went with it */
  load(&env, &nca);
  test_full_handle_table(&env);
  emulator_unload_program(&env.emu);
  load(&env, &nca);
  test_sessions_do_not_survive_unload(&env, &nca);

  emulator_destroy(&env.emu);
  fixture_buffer_free(&nca_image);
  printf("[" CHECK_NAME "] all checks passed\n");
  return 0;
}
