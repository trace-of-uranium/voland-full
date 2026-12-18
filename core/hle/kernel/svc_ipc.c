/**
 * IPC SVCs. See svc_ipc.h for the register ABI (verified against libnx's
 * svc.s), scope, and the session-rollback rules.
 */
#include "hle/kernel/svc_ipc.h"

#include "common/assert.h"
#include "common/log.h"
#include "hle/kernel/scheduler.h"
#include "hle/kernel/svc_thread.h"

#include <string.h>

/* Named-port name limit: up to 11 characters + NUL. Voland recognises
 * exactly "sm:" (svc_ipc.h) - everything else is kernel/sysmodule-internal
 * on real Horizon. */
#define SVC_IPC_PORT_NAME_MAX_BYTES 12u
#define SVC_IPC_SM_PORT_NAME "sm:"

/* Results of the service framework, not the kernel (module 10, "sf"):
 * they come back in the response's CMIF Result, and the SVC succeeds.
 * Recalled from Horizon (DESIGN.md §12, v3.53), to be re-checked. */
#define SVC_IPC_SF_MODULE 10u
#define SVC_IPC_RESULT_NOT_SUPPORTED HLE_MAKE_RESULT(SVC_IPC_SF_MODULE, 1u)
#define SVC_IPC_RESULT_TARGET_NOT_FOUND HLE_MAKE_RESULT(SVC_IPC_SF_MODULE, 261u)
#define SVC_IPC_RESULT_OUT_OF_DOMAIN_ENTRIES HLE_MAKE_RESULT(SVC_IPC_SF_MODULE, 301u)

static const char *session_name(const IPC_Session *session) {
  return session->object.interface ? session->object.interface->name : "<unbound>";
}

/* Opens a session bound to `object` - into `domain` if that is not
 * IPC_NO_DOMAIN, taking a reference to it - and a handle naming it.
 * Returns the guest-visible Result; on success *out_handle is the handle.
 * On failure nothing stays allocated. */
static uint32_t open_session(HLE_Context *context, Service_Object object, uint32_t domain,
                             uint32_t *out_handle) {
  const uint32_t slot = ipc_session_alloc(&context->sessions, object);
  if (slot == IPC_NO_SESSION) return HLE_RESULT_OUT_OF_SESSIONS;
  const Error err =
      handle_table_add(&context->handles, KERNEL_OBJECT_SESSION, slot, out_handle);
  if (!error_is_ok(err)) {
    const bool freed = ipc_session_free(&context->sessions, slot);
    SWITCH_ASSERT_ALWAYS(freed, "svc_ipc: freeing a session slot that was just allocated");
    return HLE_RESULT_OUT_OF_HANDLES;
  }
  if (domain != IPC_NO_DOMAIN) {
    const bool shared = ipc_domain_ref(&context->domains, domain);
    SWITCH_ASSERT_ALWAYS(shared, "svc_ipc: cloning into a domain that is not live");
    ipc_session_at(&context->sessions, slot)->domain = domain;
  }
  return HLE_RESULT_SUCCESS;
}

/* Closes the first `count` handles of `handles` - the rollback for a
 * response whose handles never reach the guest. */
static void close_handles(HLE_Context *context, const uint32_t *handles, uint32_t count) {
  for (uint32_t i = 0; i < count; i++) {
    const uint32_t closed = svc_close_handle(context, handles[i]);
    SWITCH_ASSERT_ALWAYS(closed == HLE_RESULT_SUCCESS, "svc_ipc: rolling back a handle that was never opened");
  }
}

/* Gives the guest a handle to a copy-handle object (ipc.h: readable events
 * only). Returns the guest-visible Result. */
static uint32_t open_copy_handle(HLE_Context *context, IPC_Out_Handle out, uint32_t *out_handle) {
  SWITCH_ASSERT_ALWAYS(out.kind == KERNEL_OBJECT_READABLE_EVENT,
                       "svc_ipc: a copy handle of a kind ipc_response_add_copy_handle refuses");
  const bool shared = event_pool_ref_half(&context->events, out.object, true);
  SWITCH_ASSERT_ALWAYS(shared, "svc_ipc: a service handed out a readable half it holds no reference to");
  if (!error_is_ok(handle_table_add(&context->handles, out.kind, out.object, out_handle))) {
    const bool released = event_pool_release_half(&context->events, out.object, true);
    SWITCH_ASSERT_ALWAYS(released, "svc_ipc: releasing a reference just taken");
    return HLE_RESULT_OUT_OF_HANDLES;
  }
  return HLE_RESULT_SUCCESS;
}

/* True if every page of [gva, gva + size) is mapped with `perms`. An empty
 * buffer is always accessible (libnx's "no buffer"). */
static bool accessible(const VMM_Context *vmm, uint64_t gva, uint64_t size, uint32_t perms) {
  if (size == 0) return true;
  if (gva + size < gva) return false;
  uint64_t at = gva;
  const uint64_t end = gva + size;
  while (at < end) {
    VMM_Region_Info info;
    if (!error_is_ok(vmm_query(vmm, at, &info)) || !info.is_mapped ||
        (info.perms & perms) != perms || info.base_gva + info.size <= at) {
      return false;
    }
    at = info.base_gva + info.size;
  }
  return true;
}

static bool buffers_accessible(const VMM_Context *vmm, const IPC_Buffer *buffers, uint32_t count,
                               uint32_t perms) {
  for (uint32_t i = 0; i < count; i++) {
    if (!accessible(vmm, buffers[i].gva, buffers[i].size, perms)) return false;
  }
  return true;
}

/* Copy handles may be pseudo-handles; moved handles must be real ones. */
static bool handles_valid(const HLE_Context *context, const IPC_Request *req) {
  for (uint32_t i = 0; i < req->copy_handle_count; i++) {
    const uint32_t h = req->copy_handles[i];
    if (h == HANDLE_PSEUDO_CURRENT_THREAD || h == HANDLE_PSEUDO_CURRENT_PROCESS) continue;
    if (!handle_table_get(&context->handles, h, KERNEL_OBJECT_NONE, NULL, NULL)) return false;
  }
  for (uint32_t i = 0; i < req->move_handle_count; i++) {
    if (!handle_table_get(&context->handles, req->move_handles[i], KERNEL_OBJECT_NONE, NULL, NULL)) {
      return false;
    }
  }
  return true;
}

/* The calling thread's TLS block: the command buffer's home (svc_ipc.h). */
static uint64_t caller_tls(const HLE_Context *context) {
  const Guest_Thread *self =
      context->scheduler ? scheduler_current_thread(context->scheduler) : NULL;
  return self ? self->tls_gva : context->process->main_thread_tls_gva;
}

/* What a request's answer needs once the service (or the Control and
 * domain layers below) has built it: the response, the domain each moved
 * session joins (Control's clones), the domain ids the moved objects got
 * (domain sessions), and a conversion to undo if the answer never
 * reaches the guest. */
typedef struct Delivery {
  IPC_Response response;
  uint32_t domains[IPC_MAX_OUT_OBJECTS];
  uint32_t object_ids[IPC_MAX_OUT_OBJECTS];
  bool is_domain;
  uint32_t converted; /* the domain ConvertCurrentObjectToDomain made */
} Delivery;

/* Gives the moved objects of a domain response their ids. If the domain
 * runs out, the ones already added go again and the answer becomes
 * OutOfDomainEntries with nothing in it. */
static void add_domain_objects(HLE_Context *context, uint32_t domain, Delivery *d) {
  for (uint32_t i = 0; i < d->response.out_object_count; i++) {
    d->object_ids[i] = ipc_domain_add_object(&context->domains, domain, d->response.out_objects[i]);
    if (d->object_ids[i] != IPC_NO_OBJECT_ID) continue;
    for (uint32_t j = 0; j < i; j++) {
      const bool removed = ipc_domain_remove_object(&context->domains, domain, d->object_ids[j]);
      SWITCH_ASSERT_ALWAYS(removed, "svc_ipc: removing an object id just added");
    }
    memset(&d->response, 0, sizeof(d->response));
    d->response.result = SVC_IPC_RESULT_OUT_OF_DOMAIN_ENTRIES;
    return;
  }
}

/* A request on a domain session: SendMessage to one of its objects, or
 * Close of one (ipc.h). Unknown ids, target or input, are
 * TargetNotFound. */
static void domain_request(HLE_Context *context, IPC_Session *session, IPC_Request *req,
                           Delivery *d) {
  d->is_domain = true;
  if (req->domain_type == IPC_CMIF_DOMAIN_CLOSE) {
    d->response.result = ipc_domain_remove_object(&context->domains, session->domain, req->object_id)
                             ? HLE_RESULT_SUCCESS
                             : SVC_IPC_RESULT_TARGET_NOT_FOUND;
    return;
  }
  Service_Object *target = ipc_domain_object(&context->domains, session->domain, req->object_id);
  if (!target) {
    d->response.result = SVC_IPC_RESULT_TARGET_NOT_FOUND;
    return;
  }
  for (uint32_t i = 0; i < req->in_object_count; i++) {
    const Service_Object *in =
        ipc_domain_object(&context->domains, session->domain, req->in_object_ids[i]);
    if (!in) {
      d->response.result = SVC_IPC_RESULT_TARGET_NOT_FOUND;
      return;
    }
    req->in_objects[i] = *in;
  }
  ipc_dispatch(target, req, &d->response);
  if (d->response.result == HLE_RESULT_NOT_IMPLEMENTED) {
    log_warn("[hle] SendSyncRequest: unimplemented command 0x%x on \"%s\" (domain object %u)",
             req->command_id, target->interface ? target->interface->name : "<unbound>",
             req->object_id);
  }
  add_domain_objects(context, session->domain, d);
}

/* The Control requests (ipc.h's IPC_CONTROL_*): about the session itself,
 * never domain-wrapped, answered with plain responses. */
static void control(HLE_Context *context, IPC_Session *session, const IPC_Request *req,
                    Delivery *d) {
  IPC_Response *res = &d->response;
  switch (req->command_id) {
  case IPC_CONTROL_CONVERT_TO_DOMAIN: {
    if (session->domain != IPC_NO_DOMAIN) {
      res->result = SVC_IPC_RESULT_NOT_SUPPORTED;
      return;
    }
    const uint32_t domain = ipc_domain_alloc(&context->domains);
    if (domain == IPC_NO_DOMAIN) {
      res->result = SVC_IPC_RESULT_OUT_OF_DOMAIN_ENTRIES;
      return;
    }
    const uint32_t id = ipc_domain_add_object(&context->domains, domain, session->object);
    SWITCH_ASSERT_ALWAYS(id != IPC_NO_OBJECT_ID, "svc_ipc: a fresh domain refused its first object");
    session->domain = domain;
    d->converted = domain;
    const bool added = ipc_response_add_data(res, &id, sizeof(id));
    SWITCH_ASSERT_ALWAYS(added, "svc_ipc: one word of output");
    return;
  }
  case IPC_CONTROL_COPY_FROM_DOMAIN: {
    uint32_t id = IPC_NO_OBJECT_ID;
    if (req->data_size >= sizeof(id)) memcpy(&id, req->data, sizeof(id));
    const Service_Object *object =
        session->domain == IPC_NO_DOMAIN
            ? NULL
            : ipc_domain_object(&context->domains, session->domain, id);
    if (!object) {
      res->result = SVC_IPC_RESULT_TARGET_NOT_FOUND;
      return;
    }
    const bool added = ipc_response_add_move_object(res, *object);
    SWITCH_ASSERT_ALWAYS(added, "svc_ipc: one moved object");
    return;
  }
  case IPC_CONTROL_CLONE:
  case IPC_CONTROL_CLONE_EX: {
    /* The Ex tag is ignored. A clone of a domain session joins the same
     * domain, so it sees the same objects. */
    const bool added = ipc_response_add_move_object(res, session->object);
    SWITCH_ASSERT_ALWAYS(added, "svc_ipc: one moved object");
    d->domains[0] = session->domain;
    return;
  }
  case IPC_CONTROL_QUERY_POINTER_BUFFER_SIZE: {
    const uint16_t size =
        session->object.interface ? session->object.interface->pointer_buffer_size : 0u;
    const bool added = ipc_response_add_data(res, &size, sizeof(size));
    SWITCH_ASSERT_ALWAYS(added, "svc_ipc: one halfword of output");
    return;
  }
  default:
    log_warn("[hle] SendSyncRequest: unimplemented Control request 0x%x on \"%s\"",
             req->command_id, session_name(session));
    res->result = HLE_RESULT_NOT_IMPLEMENTED;
    return;
  }
}

/* Undoes everything a domain answer added if it never reaches the guest. */
static void remove_domain_objects(HLE_Context *context, const IPC_Session *session,
                                  const Delivery *d) {
  if (!d->is_domain) return;
  for (uint32_t i = 0; i < d->response.out_object_count; i++) {
    const bool removed = ipc_domain_remove_object(&context->domains, session->domain, d->object_ids[i]);
    SWITCH_ASSERT_ALWAYS(removed, "svc_ipc: removing an object id this answer added");
  }
}

static void undo_conversion(HLE_Context *context, IPC_Session *session, const Delivery *d) {
  if (d->converted == IPC_NO_DOMAIN) return;
  const bool released = ipc_domain_unref(&context->domains, d->converted);
  SWITCH_ASSERT_ALWAYS(released, "svc_ipc: undoing a conversion just made");
  session->domain = IPC_NO_DOMAIN;
}

/* Gives the guest a handle per copy handle and per moved session, in
 * order, writes the answer and copies it back to TLS - ipc_response_write
 * only serialises (ipc.h). Any failure rolls back every handle, object id
 * and conversion this answer made: what the guest never receives must
 * not hold anything. Returns SendSyncRequest's own Result. */
static uint32_t deliver(HLE_Context *context, IPC_Session *session, Delivery *d,
                        uint8_t *command_buffer, uint64_t tls_gva) {
  const IPC_Response *response = &d->response;
  const uint32_t moved_sessions = d->is_domain ? 0u : response->out_object_count;
  uint32_t copy_handles[IPC_MAX_OUT_COPY_HANDLES];
  uint32_t out_handles[IPC_MAX_OUT_OBJECTS];
  uint32_t result = HLE_RESULT_SUCCESS;
  uint32_t copies_open = 0;
  uint32_t sessions_open = 0;
  for (; copies_open < response->copy_handle_count && result == HLE_RESULT_SUCCESS; copies_open++) {
    result = open_copy_handle(context, response->copy_handles[copies_open], &copy_handles[copies_open]);
    if (result != HLE_RESULT_SUCCESS) break;
  }
  for (; sessions_open < moved_sessions && result == HLE_RESULT_SUCCESS; sessions_open++) {
    result = open_session(context, response->out_objects[sessions_open], d->domains[sessions_open],
                          &out_handles[sessions_open]);
    if (result != HLE_RESULT_SUCCESS) break;
  }

  if (result == HLE_RESULT_SUCCESS) {
    const Error write_err = ipc_response_write(
        command_buffer, TLS_IPC_COMMAND_BUFFER_BYTES, response, copy_handles,
        response->copy_handle_count, out_handles, moved_sessions, d->object_ids, d->is_domain);
    SWITCH_ASSERT_ALWAYS(error_is_ok(write_err),
                         "hle_svc_send_sync_request: ipc_response_write failed on a response this "
                         "function built itself");
    const Error write_back_err =
        vmm_write_block(context->vmm, tls_gva, command_buffer, TLS_IPC_COMMAND_BUFFER_BYTES);
    if (error_is_ok(write_back_err)) return HLE_RESULT_SUCCESS;
    result = HLE_RESULT_INVALID_POINTER;
  }

  close_handles(context, out_handles, sessions_open);
  close_handles(context, copy_handles, copies_open);
  remove_domain_objects(context, session, d);
  undo_conversion(context, session, d);
  return result;
}

void hle_svc_connect_to_named_port(HLE_Context *context, CPU_State *cpu_state) {
  CPU_Register_File *regs = context->cpu_backend->get_register_file(cpu_state);

  /* Verified ABI (svc_ipc.h): the name pointer arrives in X1 - the
   * out-handle pointer (X0 in the caller's local frame) is never read by
   * the kernel, same reasoning as SetHeapSize's X0 (svc_memory.h). */
  const uint64_t name_gva = regs->x[1];

  /* Byte by byte up to the NUL, like the kernel's user-string copy: a
   * valid name that ends just before an unmapped page must not fault. */
  char name[SVC_IPC_PORT_NAME_MAX_BYTES];
  uint32_t length = 0;
  for (;;) {
    if (length == SVC_IPC_PORT_NAME_MAX_BYTES) {
      regs->x[0] = HLE_RESULT_OUT_OF_RANGE; /* no NUL within the limit */
      return;
    }
    const Error read_err = vmm_read_block(context->vmm, name_gva + length, &name[length], 1);
    if (!error_is_ok(read_err)) {
      regs->x[0] = HLE_RESULT_INVALID_POINTER;
      return;
    }
    if (name[length] == '\0') break;
    length++;
  }

  if (strcmp(name, SVC_IPC_SM_PORT_NAME) != 0) {
    log_warn("[hle] ConnectToNamedPort: unknown port \"%s\"", name);
    regs->x[0] = HLE_RESULT_NOT_FOUND;
    return;
  }

  uint32_t handle = HANDLE_INVALID;
  const uint32_t result = open_session(context, context->sm_object, IPC_NO_DOMAIN, &handle);
  regs->x[0] = result;
  if (result == HLE_RESULT_SUCCESS) regs->x[1] = handle;
}

void hle_svc_send_sync_request(HLE_Context *context, CPU_State *cpu_state) {
  CPU_Register_File *regs = context->cpu_backend->get_register_file(cpu_state);
  const uint32_t handle = (uint32_t)regs->x[0];

  uint32_t slot = 0;
  const bool found =
      handle_table_get(&context->handles, handle, KERNEL_OBJECT_SESSION, NULL, &slot);
  IPC_Session *session = found ? ipc_session_at(&context->sessions, slot) : NULL;
  if (!session) {
    regs->x[0] = HLE_RESULT_INVALID_HANDLE;
    return;
  }
  if (session->server_closed) {
    regs->x[0] = HLE_RESULT_CONNECTION_CLOSED;
    return;
  }

  /* The whole command buffer round-trips through a local copy (vmm.h:
   * "HLE buffer traffic") rather than a vmm_guest_to_host borrow - this
   * keeps IPC_Request::data valid for the full
   * parse/dispatch/write_response chain below without any borrow-scope
   * bookkeeping, at the cost of one extra 0x100-byte copy each way. */
  uint8_t command_buffer[TLS_IPC_COMMAND_BUFFER_BYTES];
  const uint64_t tls_gva = caller_tls(context);
  const Error read_err =
      vmm_read_block(context->vmm, tls_gva, command_buffer, sizeof(command_buffer));
  if (!error_is_ok(read_err)) {
    regs->x[0] = HLE_RESULT_INVALID_POINTER;
    return;
  }

  IPC_Request request;
  const Error parse_err =
      ipc_request_parse(command_buffer, sizeof(command_buffer), session->domain != IPC_NO_DOMAIN,
                        &request);
  if (!error_is_ok(parse_err)) {
    log_warn("[hle] SendSyncRequest: malformed or unsupported request on \"%s\" (%s)",
             session_name(session), parse_err.message);
    regs->x[0] = parse_err.code == RESULT_NOT_IMPLEMENTED ? HLE_RESULT_NOT_IMPLEMENTED
                                                           : HLE_RESULT_INVALID_POINTER;
    return;
  }

  /* What the kernel checks before delivering a request: every handle
   * names a live object, and every buffer is mapped the way the service
   * will use it (A and X read, B and C written, W both). */
  if (!handles_valid(context, &request)) {
    regs->x[0] = HLE_RESULT_INVALID_HANDLE;
    return;
  }
  if (!buffers_accessible(context->vmm, request.x_buffers, request.x_count, VMM_PERM_R) ||
      !buffers_accessible(context->vmm, request.a_buffers, request.a_count, VMM_PERM_R) ||
      !buffers_accessible(context->vmm, request.b_buffers, request.b_count, VMM_PERM_W) ||
      !buffers_accessible(context->vmm, request.w_buffers, request.w_count, VMM_PERM_RW) ||
      !buffers_accessible(context->vmm, request.c_buffers, request.c_count, VMM_PERM_W)) {
    regs->x[0] = HLE_RESULT_INVALID_MEMORY_STATE;
    return;
  }
  /* The pid is the kernel's, never the guest's (ipc.h). */
  if (request.has_pid) request.pid = context->process->process_id;
  request.vmm = context->vmm;

  /* Delivered: handles the request moves leave the guest's table. */
  for (uint32_t i = 0; i < request.move_handle_count; i++) {
    const uint32_t closed = svc_close_handle(context, request.move_handles[i]);
    SWITCH_ASSERT_ALWAYS(closed == HLE_RESULT_SUCCESS, "svc_ipc: a moved handle checked just above");
  }

  if (request.type == IPC_MESSAGE_TYPE_CLOSE) {
    /* libnx's serviceClose: Close, then svcCloseHandle. The server end
     * goes away and nothing is written back; libnx discards this SVC's
     * Result, so success is reported rather than modelling the exact
     * kernel Result for a request the server answers by closing. */
    session->server_closed = true;
    regs->x[0] = HLE_RESULT_SUCCESS;
    return;
  }

  Delivery delivery;
  memset(&delivery, 0, sizeof(delivery));
  for (uint32_t i = 0; i < IPC_MAX_OUT_OBJECTS; i++) delivery.domains[i] = IPC_NO_DOMAIN;
  delivery.converted = IPC_NO_DOMAIN;
  if (request.type == IPC_MESSAGE_TYPE_CONTROL) {
    control(context, session, &request, &delivery);
  } else if (session->domain != IPC_NO_DOMAIN) {
    domain_request(context, session, &request, &delivery);
  } else {
    ipc_dispatch(&session->object, &request, &delivery.response);
    if (delivery.response.result == HLE_RESULT_NOT_IMPLEMENTED) {
      log_warn("[hle] SendSyncRequest: unimplemented command 0x%x on \"%s\"", request.command_id,
               session_name(session));
    }
  }
  regs->x[0] = deliver(context, session, &delivery, command_buffer, tls_gva);

}
