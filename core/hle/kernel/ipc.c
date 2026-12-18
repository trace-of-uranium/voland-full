/**
 * HIPC + CMIF framing, service-object dispatch, and the Phase 1 session
 * table. See ipc.h for scope, the flagged simplifications, and the wire
 * layout (verified against libnx's sf/hipc.h and sf/cmif.h).
 */
#include "hle/kernel/ipc.h"

#include "hle/hle.h" /* HLE_RESULT_* / HLE_MAKE_RESULT (hle.h is not
                      * ipc.h's dependency - only ipc.c's, for these
                      * value-level constants; see ipc.h's header comment) */

#include <string.h>

static uint32_t read_u32(const uint8_t *p) {
  uint32_t v;
  memcpy(&v, p, sizeof(v));
  return v;
}

static uint64_t read_u64(const uint8_t *p) {
  uint64_t v;
  memcpy(&v, p, sizeof(v));
  return v;
}

static uint16_t read_u16(const uint8_t *p) {
  uint16_t v;
  memcpy(&v, p, sizeof(v));
  return v;
}

static void write_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, sizeof(v)); }

static uint32_t align_up(uint32_t value, uint32_t align) {
  return (value + align - 1u) & ~(align - 1u);
}

/* ------------------------------------------------------------------ */
/* IPC_Response.                                                        */
/* ------------------------------------------------------------------ */

bool ipc_response_add_move_object(IPC_Response *res, Service_Object object) {
  if (!res || res->out_object_count >= IPC_MAX_OUT_OBJECTS) return false;
  res->out_objects[res->out_object_count++] = object;
  return true;
}

bool ipc_response_add_copy_handle(IPC_Response *res, Kernel_Object_Kind kind, uint32_t object) {
  if (!res || kind != KERNEL_OBJECT_READABLE_EVENT ||
      res->copy_handle_count >= IPC_MAX_OUT_COPY_HANDLES) {
    return false;
  }
  res->copy_handles[res->copy_handle_count++] = (IPC_Out_Handle){kind, object};
  return true;
}

bool ipc_response_add_data(IPC_Response *res, const void *bytes, uint32_t size) {
  if (!res || (!bytes && size > 0) || size > IPC_MAX_OUT_DATA_BYTES - res->data_size) return false;
  if (size > 0) memcpy(res->data + res->data_size, bytes, size);
  res->data_size += size;
  return true;
}

/* ------------------------------------------------------------------ */
/* Buffer access.                                                       */
/* ------------------------------------------------------------------ */

static bool in_buffer(const IPC_Buffer *buffer, uint64_t offset, uint64_t size) {
  return offset <= buffer->size && size <= buffer->size - offset;
}

HLE_Service_Result ipc_buffer_read(const IPC_Request *req, const IPC_Buffer *buffer,
                                   uint64_t offset, void *dst, uint64_t size) {
  if (!req || !req->vmm || !buffer || (!dst && size > 0) || !in_buffer(buffer, offset, size)) {
    return HLE_RESULT_INVALID_MEMORY_STATE;
  }
  return error_is_ok(vmm_read_block(req->vmm, buffer->gva + offset, dst, size))
             ? HLE_RESULT_SUCCESS
             : HLE_RESULT_INVALID_MEMORY_STATE;
}

HLE_Service_Result ipc_buffer_write(const IPC_Request *req, const IPC_Buffer *buffer,
                                    uint64_t offset, const void *src, uint64_t size) {
  if (!req || !req->vmm || !buffer || (!src && size > 0) || !in_buffer(buffer, offset, size)) {
    return HLE_RESULT_INVALID_MEMORY_STATE;
  }
  return error_is_ok(vmm_write_block(req->vmm, buffer->gva + offset, src, size))
             ? HLE_RESULT_SUCCESS
             : HLE_RESULT_INVALID_MEMORY_STATE;
}

/* ------------------------------------------------------------------ */
/* Session table.                                                       */
/* ------------------------------------------------------------------ */

void ipc_session_table_init(IPC_Session_Table *table) {
  if (!table) return;
  memset(table, 0, sizeof(*table));
}

uint32_t ipc_session_alloc(IPC_Session_Table *table, Service_Object object) {
  if (!table) return IPC_NO_SESSION;
  for (uint32_t i = 0; i < IPC_MAX_SESSIONS; i++) {
    if (table->in_use[i]) continue;
    table->in_use[i] = true;
    memset(&table->sessions[i], 0, sizeof(table->sessions[i]));
    table->sessions[i].object = object;
    table->sessions[i].domain = IPC_NO_DOMAIN;
    return i;
  }
  return IPC_NO_SESSION;
}

IPC_Session *ipc_session_at(IPC_Session_Table *table, uint32_t slot) {
  if (!table || slot >= IPC_MAX_SESSIONS || !table->in_use[slot]) return NULL;
  return &table->sessions[slot];
}

bool ipc_session_free(IPC_Session_Table *table, uint32_t slot) {
  if (!table || slot >= IPC_MAX_SESSIONS || !table->in_use[slot]) return false;
  table->in_use[slot] = false;
  memset(&table->sessions[slot], 0, sizeof(table->sessions[slot]));
  table->sessions[slot].domain = IPC_NO_DOMAIN;
  return true;
}

/* ------------------------------------------------------------------ */
/* Domain table.                                                        */
/* ------------------------------------------------------------------ */

void ipc_domain_table_init(IPC_Domain_Table *table) {
  if (!table) return;
  memset(table, 0, sizeof(*table));
}

static IPC_Domain *domain_at(IPC_Domain_Table *table, uint32_t domain) {
  if (!table || domain >= IPC_MAX_DOMAINS || !table->in_use[domain]) return NULL;
  return &table->domains[domain];
}

uint32_t ipc_domain_alloc(IPC_Domain_Table *table) {
  if (!table) return IPC_NO_DOMAIN;
  for (uint32_t i = 0; i < IPC_MAX_DOMAINS; i++) {
    if (table->in_use[i]) continue;
    table->in_use[i] = true;
    memset(&table->domains[i], 0, sizeof(table->domains[i]));
    table->domains[i].session_refs = 1;
    return i;
  }
  return IPC_NO_DOMAIN;
}

bool ipc_domain_ref(IPC_Domain_Table *table, uint32_t domain) {
  IPC_Domain *d = domain_at(table, domain);
  if (!d || d->session_refs == UINT32_MAX) return false;
  d->session_refs++;
  return true;
}

bool ipc_domain_unref(IPC_Domain_Table *table, uint32_t domain) {
  IPC_Domain *d = domain_at(table, domain);
  if (!d) return false;
  if (--d->session_refs == 0) {
    table->in_use[domain] = false;
    memset(d, 0, sizeof(*d));
  }
  return true;
}

uint32_t ipc_domain_add_object(IPC_Domain_Table *table, uint32_t domain, Service_Object object) {
  IPC_Domain *d = domain_at(table, domain);
  if (!d) return IPC_NO_OBJECT_ID;
  for (uint32_t i = 0; i < IPC_MAX_DOMAIN_OBJECTS; i++) {
    if (d->live[i]) continue;
    d->live[i] = true;
    d->objects[i] = object;
    return i + 1u;
  }
  return IPC_NO_OBJECT_ID;
}

Service_Object *ipc_domain_object(IPC_Domain_Table *table, uint32_t domain, uint32_t id) {
  IPC_Domain *d = domain_at(table, domain);
  if (!d || id == IPC_NO_OBJECT_ID || id > IPC_MAX_DOMAIN_OBJECTS || !d->live[id - 1u]) return NULL;
  return &d->objects[id - 1u];
}

bool ipc_domain_remove_object(IPC_Domain_Table *table, uint32_t domain, uint32_t id) {
  if (!ipc_domain_object(table, domain, id)) return false;
  IPC_Domain *d = &table->domains[domain];
  d->live[id - 1u] = false;
  memset(&d->objects[id - 1u], 0, sizeof(d->objects[id - 1u]));
  return true;
}

/* ------------------------------------------------------------------ */
/* Parse.                                                               */
/* ------------------------------------------------------------------ */

static IPC_Buffer parse_x(const uint8_t *p) {
  const uint32_t word0 = read_u32(p);
  const uint64_t high = (word0 >> IPC_HIPC_X_ADDRESS_HIGH_SHIFT) & IPC_HIPC_X_ADDRESS_HIGH_MASK;
  const uint64_t mid = (word0 >> IPC_HIPC_X_ADDRESS_MID_SHIFT) & IPC_HIPC_X_ADDRESS_MID_MASK;
  IPC_Buffer b;
  b.gva = (uint64_t)read_u32(p + 4) | (mid << IPC_HIPC_X_ADDRESS_MID_POS) |
          (high << IPC_HIPC_X_ADDRESS_HIGH_POS);
  b.size = (word0 >> IPC_HIPC_X_SIZE_SHIFT) & IPC_HIPC_X_SIZE_MASK;
  b.aux = word0 & IPC_HIPC_X_INDEX_MASK;
  return b;
}

static IPC_Buffer parse_abw(const uint8_t *p) {
  const uint32_t word2 = read_u32(p + 8);
  const uint64_t high = (word2 >> IPC_HIPC_BUFFER_ADDRESS_HIGH_SHIFT) & IPC_HIPC_BUFFER_ADDRESS_HIGH_MASK;
  const uint64_t mid = (word2 >> IPC_HIPC_BUFFER_ADDRESS_MID_SHIFT) & IPC_HIPC_BUFFER_ADDRESS_MID_MASK;
  const uint64_t size_high = (word2 >> IPC_HIPC_BUFFER_SIZE_HIGH_SHIFT) & IPC_HIPC_BUFFER_SIZE_HIGH_MASK;
  IPC_Buffer b;
  b.gva = (uint64_t)read_u32(p + 4) | (mid << IPC_HIPC_BUFFER_ADDRESS_MID_POS) |
          (high << IPC_HIPC_BUFFER_ADDRESS_HIGH_POS);
  b.size = (uint64_t)read_u32(p) | (size_high << IPC_HIPC_BUFFER_SIZE_HIGH_POS);
  b.aux = word2 & IPC_HIPC_BUFFER_MODE_MASK;
  return b;
}

static IPC_Buffer parse_c(const uint8_t *p) {
  const uint32_t word1 = read_u32(p + 4);
  IPC_Buffer b;
  b.gva = (uint64_t)read_u32(p) |
          ((uint64_t)(word1 & IPC_HIPC_RECV_ADDRESS_HIGH_MASK) << IPC_HIPC_RECV_ADDRESS_HIGH_POS);
  b.size = (word1 >> IPC_HIPC_RECV_SIZE_SHIFT) & IPC_HIPC_RECV_SIZE_MASK;
  b.aux = 0;
  return b;
}

/* `count` descriptors of `bytes` each at *offset, into `out`. */
static bool parse_descriptors(const uint8_t *buffer, uint32_t buffer_size, uint32_t *offset,
                              uint32_t count, uint32_t bytes, IPC_Buffer (*parse)(const uint8_t *),
                              IPC_Buffer *out) {
  if (count * bytes > buffer_size - *offset) return false;
  for (uint32_t i = 0; i < count; i++) {
    out[i] = parse(buffer + *offset);
    *offset += bytes;
  }
  return true;
}

Error ipc_request_parse(const uint8_t *buffer, uint32_t buffer_size, bool is_domain,
                        IPC_Request *out) {
  if (!buffer || !out || buffer_size != TLS_IPC_COMMAND_BUFFER_BYTES) {
    return ERR(RESULT_INVALID_ARGUMENT, "ipc_request_parse: NULL argument or bad buffer_size");
  }
  memset(out, 0, sizeof(*out));

  const uint32_t word0 = read_u32(buffer + 0);
  const uint32_t word1 = read_u32(buffer + 4);

  const uint32_t type = word0 & IPC_HIPC_TYPE_MASK;
  const uint32_t num_x = (word0 >> IPC_HIPC_NUM_X_SHIFT) & IPC_HIPC_DESCRIPTOR_COUNT_MASK;
  const uint32_t num_a = (word0 >> IPC_HIPC_NUM_A_SHIFT) & IPC_HIPC_DESCRIPTOR_COUNT_MASK;
  const uint32_t num_b = (word0 >> IPC_HIPC_NUM_B_SHIFT) & IPC_HIPC_DESCRIPTOR_COUNT_MASK;
  const uint32_t num_w = (word0 >> IPC_HIPC_NUM_W_SHIFT) & IPC_HIPC_DESCRIPTOR_COUNT_MASK;
  const uint32_t num_data_words = word1 & IPC_HIPC_NUM_DATA_WORDS_MASK;
  const uint32_t recv_static_mode =
      (word1 >> IPC_HIPC_RECV_STATIC_MODE_SHIFT) & IPC_HIPC_RECV_STATIC_MODE_MASK;
  const bool has_special_header = (word1 & IPC_HIPC_HAS_SPECIAL_HEADER_BIT) != 0;

  if (type == (uint32_t)IPC_MESSAGE_TYPE_TIPC_CLOSE ||
      type >= (uint32_t)IPC_MESSAGE_TYPE_TIPC_REQUEST_BASE) {
    return ERR(RESULT_NOT_IMPLEMENTED, "ipc_request_parse: TIPC messages are deferred (ipc.h)");
  }
  IPC_Message_Type kind;
  switch (type) {
  case IPC_MESSAGE_TYPE_REQUEST:
  case IPC_MESSAGE_TYPE_REQUEST_WITH_CONTEXT:
    kind = IPC_MESSAGE_TYPE_REQUEST;
    break;
  case IPC_MESSAGE_TYPE_CONTROL:
  case IPC_MESSAGE_TYPE_CONTROL_WITH_CONTEXT:
    kind = IPC_MESSAGE_TYPE_CONTROL;
    break;
  case IPC_MESSAGE_TYPE_CLOSE:
    kind = IPC_MESSAGE_TYPE_CLOSE;
    break;
  default:
    return ERR(RESULT_NOT_IMPLEMENTED,
              "ipc_request_parse: legacy and invalid message types are not supported");
  }
  if (recv_static_mode != 0 && recv_static_mode < IPC_HIPC_RECV_STATIC_MODE_AUTO) {
    return ERR(RESULT_NOT_IMPLEMENTED, "ipc_request_parse: receive-list mode 1 is not produced by libnx");
  }

  uint32_t offset = IPC_HIPC_HEADER_BYTES;
  if (has_special_header) {
    const uint32_t special = read_u32(buffer + offset);
    offset += IPC_HIPC_SPECIAL_HEADER_BYTES;
    out->copy_handle_count = (special >> IPC_HIPC_NUM_COPY_HANDLES_SHIFT) & IPC_HIPC_HANDLE_COUNT_MASK;
    out->move_handle_count = (special >> IPC_HIPC_NUM_MOVE_HANDLES_SHIFT) & IPC_HIPC_HANDLE_COUNT_MASK;
    if ((special & IPC_HIPC_SEND_PID_BIT) != 0) {
      out->pid = read_u64(buffer + offset);
      offset += IPC_HIPC_PID_BYTES;
      out->has_pid = true;
    }
    /* 8 + 4 + 8 + 30 handles * 4 = 140 bytes at most: inside the buffer. */
    for (uint32_t i = 0; i < out->copy_handle_count; i++) {
      out->copy_handles[i] = read_u32(buffer + offset);
      offset += IPC_HIPC_HANDLE_BYTES;
    }
    for (uint32_t i = 0; i < out->move_handle_count; i++) {
      out->move_handles[i] = read_u32(buffer + offset);
      offset += IPC_HIPC_HANDLE_BYTES;
    }
  }

  if (!parse_descriptors(buffer, buffer_size, &offset, num_x, IPC_HIPC_X_DESCRIPTOR_BYTES, parse_x,
                         out->x_buffers) ||
      !parse_descriptors(buffer, buffer_size, &offset, num_a, IPC_HIPC_BUFFER_DESCRIPTOR_BYTES,
                         parse_abw, out->a_buffers) ||
      !parse_descriptors(buffer, buffer_size, &offset, num_b, IPC_HIPC_BUFFER_DESCRIPTOR_BYTES,
                         parse_abw, out->b_buffers) ||
      !parse_descriptors(buffer, buffer_size, &offset, num_w, IPC_HIPC_BUFFER_DESCRIPTOR_BYTES,
                         parse_abw, out->w_buffers)) {
    return ERR(RESULT_MEMORY_FAULT, "ipc_request_parse: buffer descriptors run past the command buffer");
  }
  out->x_count = num_x;
  out->a_count = num_a;
  out->b_count = num_b;
  out->w_count = num_w;

  /* The raw data section starts right after the last descriptor and
   * num_data_words covers all of it, alignment padding included (ipc.h). */
  const uint32_t data_start = offset;
  const uint32_t data_end = data_start + num_data_words * IPC_HIPC_DATA_WORD_BYTES;
  if (data_end > buffer_size) {
    return ERR(RESULT_MEMORY_FAULT, "ipc_request_parse: declared data size runs past the command buffer");
  }

  /* The receive list follows the raw data. */
  if (recv_static_mode >= IPC_HIPC_RECV_STATIC_MODE_AUTO) {
    uint32_t list_offset = data_end;
    const uint32_t entries = recv_static_mode == IPC_HIPC_RECV_STATIC_MODE_AUTO
                                 ? 1u
                                 : recv_static_mode - IPC_HIPC_RECV_STATIC_MODE_AUTO;
    if (!parse_descriptors(buffer, buffer_size, &list_offset, entries,
                           IPC_HIPC_RECV_LIST_ENTRY_BYTES, parse_c, out->c_buffers)) {
      return ERR(RESULT_MEMORY_FAULT, "ipc_request_parse: receive list runs past the command buffer");
    }
    out->c_count = entries;
  }

  if (kind == IPC_MESSAGE_TYPE_CLOSE) {
    /* libnx's non-domain Close carries no raw data. */
    out->type = IPC_MESSAGE_TYPE_CLOSE;
    return OK;
  }

  uint32_t cmif_offset = align_up(data_start, IPC_CMIF_ALIGN);
  uint32_t payload_end = data_end;
  if (is_domain && kind == IPC_MESSAGE_TYPE_REQUEST) {
    /* Domain header, then (SendMessage) the payload and the input object
     * ids; Control messages are never wrapped (ipc.h). */
    const uint32_t domain_offset = cmif_offset;
    if (domain_offset + IPC_CMIF_DOMAIN_HEADER_BYTES > data_end) {
      return ERR(RESULT_MEMORY_FAULT, "ipc_request_parse: raw data too short for the domain header");
    }
    const uint8_t *domain = buffer + domain_offset;
    out->domain_type = domain[IPC_CMIF_DOMAIN_TYPE_OFFSET];
    out->object_id = read_u32(domain + IPC_CMIF_DOMAIN_OBJECT_ID_OFFSET);
    out->type = IPC_MESSAGE_TYPE_REQUEST;
    if (out->domain_type == IPC_CMIF_DOMAIN_CLOSE) return OK;
    if (out->domain_type != IPC_CMIF_DOMAIN_SEND_MESSAGE) {
      return ERR(RESULT_NOT_IMPLEMENTED, "ipc_request_parse: unknown domain message type");
    }
    const uint32_t num_in = domain[IPC_CMIF_DOMAIN_NUM_IN_OBJECTS_OFFSET];
    const uint32_t payload_size = read_u16(domain + IPC_CMIF_DOMAIN_DATA_SIZE_OFFSET);
    if (num_in > IPC_MAX_IN_OBJECTS) {
      return ERR(RESULT_NOT_IMPLEMENTED, "ipc_request_parse: more input objects than libnx sends");
    }
    cmif_offset = domain_offset + IPC_CMIF_DOMAIN_HEADER_BYTES;
    payload_end = cmif_offset + payload_size;
    if (payload_size < IPC_CMIF_HEADER_BYTES ||
        payload_end + num_in * IPC_CMIF_DOMAIN_OBJECT_ID_BYTES > data_end) {
      return ERR(RESULT_MEMORY_FAULT, "ipc_request_parse: domain payload runs past the raw data");
    }
    for (uint32_t i = 0; i < num_in; i++) {
      out->in_object_ids[i] = read_u32(buffer + payload_end + i * IPC_CMIF_DOMAIN_OBJECT_ID_BYTES);
    }
    out->in_object_count = num_in;
  }
  if (cmif_offset + IPC_CMIF_HEADER_BYTES > payload_end) {
    return ERR(RESULT_MEMORY_FAULT, "ipc_request_parse: raw data too short for the aligned CMIF header");
  }
  if (read_u32(buffer + cmif_offset + IPC_CMIF_MAGIC_OFFSET) != IPC_CMIF_MAGIC_SFCI) {
    return ERR(RESULT_NOT_IMPLEMENTED, "ipc_request_parse: raw data is not an SFCI (CMIF) request");
  }
  /* Version and token are ignored: version is nonzero only for the
   * WithContext types, and no service reads the token. */

  out->type = kind;
  out->command_id = read_u32(buffer + cmif_offset + IPC_CMIF_COMMAND_ID_OFFSET);
  out->data = buffer + cmif_offset + IPC_CMIF_HEADER_BYTES;
  out->data_size = payload_end - (cmif_offset + IPC_CMIF_HEADER_BYTES);
  return OK;
}

/* ------------------------------------------------------------------ */
/* Dispatch.                                                            */
/* ------------------------------------------------------------------ */

void ipc_dispatch(Service_Object *object, const IPC_Request *req, IPC_Response *res) {
  memset(res, 0, sizeof(*res));
  if (!object || !object->interface || !req) {
    res->result = HLE_RESULT_NOT_IMPLEMENTED;
    return;
  }

  const Service_Interface *iface = object->interface;
  size_t lo = 0;
  size_t hi = iface->command_count;
  const Service_Command *found = NULL;
  while (lo < hi) {
    const size_t mid = lo + (hi - lo) / 2;
    const Service_Command *candidate = &iface->commands[mid];
    if (candidate->command_id == req->command_id) {
      found = candidate;
      break;
    }
    if (candidate->command_id < req->command_id) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }

  if (!found) {
    /* §12 unimplemented-surface policy: unknown command id is logged and
     * fed to the trace buffer by the caller (svc_ipc.c), which has the
     * log/trace access and the interface name; this function stays
     * pure. */
    res->result = HLE_RESULT_NOT_IMPLEMENTED;
    return;
  }

  res->result = found->handler(object, req, res);
}

/* ------------------------------------------------------------------ */
/* Write.                                                               */
/* ------------------------------------------------------------------ */

Error ipc_response_write(uint8_t *buffer, uint32_t buffer_size, const IPC_Response *res,
                         const uint32_t *copy_handles, uint32_t copy_handle_count,
                         const uint32_t *out_handles, uint32_t out_handle_count,
                         const uint32_t *object_ids, bool is_domain) {
  const uint32_t expected_out_handles = is_domain ? 0u : res ? res->out_object_count : 0u;
  if (!buffer || !res || buffer_size != TLS_IPC_COMMAND_BUFFER_BYTES ||
      copy_handle_count != res->copy_handle_count || out_handle_count != expected_out_handles ||
      res->out_object_count > IPC_MAX_OUT_OBJECTS ||
      (is_domain && res->out_object_count > 0 && !object_ids) ||
      copy_handle_count > IPC_MAX_OUT_COPY_HANDLES || out_handle_count > IPC_MAX_OUT_OBJECTS ||
      (copy_handle_count > 0 && !copy_handles) || (out_handle_count > 0 && !out_handles) ||
      res->data_size > IPC_MAX_OUT_DATA_BYTES) {
    return ERR(RESULT_INVALID_ARGUMENT,
              "ipc_response_write: NULL argument, bad buffer_size, handle count mismatch or "
              "oversized data");
  }
  memset(buffer, 0, buffer_size);

  const bool has_special_header = copy_handle_count > 0 || out_handle_count > 0;
  uint32_t offset = IPC_HIPC_HEADER_BYTES;
  if (has_special_header) {
    /* No pid: a response never sends its own. Copy handles come first. */
    write_u32(buffer + offset, (copy_handle_count << IPC_HIPC_NUM_COPY_HANDLES_SHIFT) |
                                   (out_handle_count << IPC_HIPC_NUM_MOVE_HANDLES_SHIFT));
    offset += IPC_HIPC_SPECIAL_HEADER_BYTES;
    for (uint32_t i = 0; i < copy_handle_count; i++) {
      write_u32(buffer + offset, copy_handles[i]);
      offset += IPC_HIPC_HANDLE_BYTES;
    }
    for (uint32_t i = 0; i < out_handle_count; i++) {
      write_u32(buffer + offset, out_handles[i]);
      offset += IPC_HIPC_HANDLE_BYTES;
    }
  }

  /* Raw data: starts right after the handles; the SFCO header sits at the
   * first aligned boundary inside it, the command's output right after.
   * Sized the way libnx sizes requests - a full padding reserve plus the
   * header and the output, rounded up to whole words. */
  /* A domain response puts its 16-byte domain header first and the
   * output object ids right after the output (ipc.h). */
  const uint32_t data_start = offset;
  const uint32_t domain_bytes = is_domain ? IPC_CMIF_DOMAIN_HEADER_BYTES : 0u;
  const uint32_t id_bytes = is_domain ? res->out_object_count * IPC_CMIF_DOMAIN_OBJECT_ID_BYTES : 0u;
  const uint32_t data_bytes = IPC_CMIF_PADDING_BYTES + domain_bytes + IPC_CMIF_HEADER_BYTES +
                              align_up(res->data_size + id_bytes, IPC_HIPC_DATA_WORD_BYTES);
  const uint32_t domain_offset = align_up(data_start, IPC_CMIF_ALIGN);
  const uint32_t cmif_offset = domain_offset + domain_bytes;
  if (data_start + data_bytes > buffer_size) {
    return ERR(RESULT_INVALID_ARGUMENT, "ipc_response_write: response does not fit the command buffer");
  }

  write_u32(buffer + cmif_offset + IPC_CMIF_MAGIC_OFFSET, IPC_CMIF_MAGIC_SFCO);
  write_u32(buffer + cmif_offset + IPC_CMIF_VERSION_OFFSET, 0);
  write_u32(buffer + cmif_offset + IPC_CMIF_RESULT_OFFSET, res->result);
  write_u32(buffer + cmif_offset + IPC_CMIF_TOKEN_OFFSET, 0);
  if (res->data_size > 0) {
    memcpy(buffer + cmif_offset + IPC_CMIF_HEADER_BYTES, res->data, res->data_size);
  }
  if (is_domain) {
    write_u32(buffer + domain_offset + IPC_CMIF_DOMAIN_NUM_OUT_OBJECTS_OFFSET, res->out_object_count);
    const uint32_t ids_offset = cmif_offset + IPC_CMIF_HEADER_BYTES + res->data_size;
    for (uint32_t i = 0; i < res->out_object_count; i++) {
      write_u32(buffer + ids_offset + i * IPC_CMIF_DOMAIN_OBJECT_ID_BYTES, object_ids[i]);
    }
  }

  /* Type 0 in word 0: libnx's response parsing never reads it (ipc.h). */
  const uint32_t word1 = ((data_bytes / IPC_HIPC_DATA_WORD_BYTES) & IPC_HIPC_NUM_DATA_WORDS_MASK) |
                         (has_special_header ? IPC_HIPC_HAS_SPECIAL_HEADER_BIT : 0u);
  write_u32(buffer + 0, (uint32_t)IPC_MESSAGE_TYPE_INVALID);
  write_u32(buffer + 4, word1);

  return OK;
}
