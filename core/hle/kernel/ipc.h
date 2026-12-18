/**
 * HIPC transport + CMIF service protocol, and the service-object dispatch
 * pattern every interface is built from. See docs/DESIGN.md §12 ("The call
 * surface: SVC -> HIPC -> CMIF") and §25 Phase 1 ("Minimal IPC + sm: stub").
 *
 * Layering, deliberately split from svc_ipc.h the same way vmm.h is split
 * from svc_memory.h: this file is the reusable protocol + dispatch
 * mechanism (parse a request, route it, write a response) with no SVC or
 * TLS knowledge; svc_ipc.h is the thin SVC-shaped layer that owns the TLS
 * command buffer and the session table and calls through to this one.
 * That split is a deviation from §2's repo-structure tree (which lists a
 * single `ipc.{h,c}`) in the same spirit as the already-shipped
 * memory.{h,c} -> svc_memory.{h,c} split (§25 Phase 1 checkbox 5); §2
 * should be updated to match in the same PR that implements this header,
 * per CLAUDE.md "deviations update the doc".
 *
 * Wire format. Verified against libnx's sf/hipc.h, sf/cmif.h, sf/tipc.h
 * and sf/service.h (switchbrew/libnx b156b47, October 2026) - the client
 * every homebrew title links - rather than against switchbrew prose
 * alone. Every field position and mask is a named constant below, and the
 * tests build their fixtures from the same constants (or as literal libnx
 * bytes), so the layout lives in exactly one place:
 *   - HIPC header (8 bytes), then the special header (4 bytes) iff
 *     word1's has_special_header bit, then the pid (8 bytes) iff the
 *     special header's send_pid bit, then copy handles, move handles, the
 *     X/A/B/W descriptors, and finally the raw data words.
 *   - The raw data section starts IMMEDIATELY after the last descriptor -
 *     not aligned - and num_data_words counts every word of it, including
 *     the alignment padding in front of the CMIF header. The CMIF header
 *     sits at the first 16-byte boundary (measured from the start of the
 *     command buffer) at or after the section start. libnx reserves a
 *     full IPC_CMIF_PADDING_BYTES for that padding in every request it
 *     sizes; responses written here do the same.
 *   - CMIF in header: magic "SFCI", version, command_id, token (4 x u32).
 *     CMIF out header: magic "SFCO", version, result, token.
 *
 * Scope for this header (Phase 1 "Minimal IPC", grown by IPC-1 and IPC-2):
 *   - IPC_MESSAGE_TYPE_REQUEST is dispatched. IPC_MESSAGE_TYPE_CLOSE is
 *     accepted: libnx's serviceClose sends one through SendSyncRequest
 *     before every svcCloseHandle on a session it owns, so rejecting it
 *     would fail every service teardown. CONTROL is handled by svc_ipc.c
 *     (v3.53), and the WithContext forms parse as REQUEST and CONTROL.
 *     LegacyRequest and LegacyControl are recognised and rejected with
 *     RESULT_NOT_IMPLEMENTED; libnx never sends them.
 *   - TIPC (type IPC_MESSAGE_TYPE_TIPC_CLOSE, or IPC_MESSAGE_TYPE_TIPC_
 *     REQUEST_BASE + command id; no SFCI header) is recognised and
 *     rejected with RESULT_NOT_IMPLEMENTED - DEFERRED, not omitted. libnx
 *     talks to sm: over CMIF for RegisterClient and GetServiceHandle on
 *     every firmware (sm.c says so explicitly) and uses TIPC only for
 *     RegisterService, which Voland does not implement (sm.h). Nintendo's
 *     own SDK reaches sm: over TIPC on firmware 12+, so retail titles
 *     need TIPC before Phase 4's first boot; see DESIGN.md §12.
 *   - X/A/B/W buffer descriptors and C receive lists (v3.52, IPC-1):
 *     parsed into IPC_Request; services reach their bytes only through
 *     ipc_buffer_read/ipc_buffer_write. Responses write no X descriptors:
 *     a service that fills a C buffer writes it directly, and libnx reads
 *     any output length from the raw data, not from a descriptor.
 *   - Handle descriptors in the REQUEST direction (v3.52): copy and move
 *     handles are parsed as the guest's handle values. The send-pid bit
 *     is parsed; svc_ipc.c replaces the pid with the kernel's.
 *   - RESPONSE direction (v3.52): output data (IPC_Response::data), copy
 *     handles (IPC_Response::copy_handles) and moved session objects
 *     (IPC_Response::out_objects), copy handles first, as HIPC orders
 *     them.
 *   - Domains and the Control messages (v3.53, IPC-2): see "Domains" and
 *     "Control request ids" below, the domain table at the end of this
 *     header, and svc_ipc.h for what each Control request does.
 *
 * Sessions and handles (v3.49): IPC_Session_Table below is only the
 * storage pool for sessions. Their handles come from the process's
 * generic handle table (handle_table.h) as KERNEL_OBJECT_SESSION entries
 * naming a slot here; svc_ipc.c pairs the two. The Phase 1 table's own
 * flat handle space is gone.
 *
 * OPEN DESIGN QUESTION for maintainer review: Service_Command_Fn's return
 * type. §12's sketch names it `HLE_ServiceResult` without defining it.
 * This header defines it as a raw Horizon Result (the same uint32_t
 * space as hle.h's HLE_RESULT_ constants and HLE_MAKE_RESULT, NOT
 * common/result.h's host-side Error) - a command handler's return value
 * becomes the response's SFCO Result verbatim, the same "write a raw code the guest
 * reads" shape every SVC handler already uses at the hle_on_svc layer.
 */
#ifndef SWITCH_HLE_KERNEL_IPC_H
#define SWITCH_HLE_KERNEL_IPC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "common/result.h"
#include "common/vmm.h"
#include "hle/kernel/handle_table.h"
#include "hle/kernel/tls.h" /* TLS_IPC_COMMAND_BUFFER_BYTES: the single source
                             * for the command-buffer size every function
                             * below bounds-checks against (no magic numbers,
                             * CLAUDE.md rule 4) */

/* ------------------------------------------------------------------ */
/* Service-object dispatch pattern (§12 "The C service-object pattern"). */
/* ------------------------------------------------------------------ */

typedef struct Service_Interface Service_Interface; /* fwd; defined below */
/* fwd; defined below. Forward-declared here at FILE scope on purpose -
 * declaring `struct IPC_Request`/`struct IPC_Response` only inside
 * Service_Command_Fn's own parameter list would give each a scope
 * limited to that prototype (a standard, easy-to-miss C rule), making it
 * a DIFFERENT, incompatible tag from the real file-scope struct these
 * typedefs name further down - every .c file that defines a
 * Service_Command_Fn would then fail to match against ipc_dispatch's own
 * IPC_Request / IPC_Response parameters. */
typedef struct IPC_Request IPC_Request;
typedef struct IPC_Response IPC_Response;

/* One instantiated interface: a vtable pointer plus opaque per-instance
 * state. sm: has exactly one Service_Object for its own lifetime (bound
 * to the session ConnectToNamedPort opens); any OTHER service a Phase 2+
 * module registers with sm (sm.h) gets its own, created by that module,
 * not by this file. */
typedef struct Service_Object {
  const Service_Interface *interface;
  void *instance; /* e.g. SM_Context* for sm:'s own object; opaque here */
} Service_Object;

/* Raw Horizon Result (see "OPEN DESIGN QUESTION" above) - becomes the
 * response's SFCO Result verbatim. Not common/result.h's Error. */
typedef uint32_t HLE_Service_Result;

typedef HLE_Service_Result (*Service_Command_Fn)(
    Service_Object *self, const IPC_Request *req, IPC_Response *res);

typedef struct Service_Command {
  uint32_t command_id;
  Service_Command_Fn handler;
  const char *name; /* trace/coverage output (§12) */
} Service_Command;

struct Service_Interface {
  const char *name;                /* e.g. "sm:", for trace/coverage */
  const Service_Command *commands; /* sorted by command_id ascending; bsearch'd */
  size_t command_count;
  /* What QueryPointerBufferSize (Control 3) answers: the size of the
   * server's pointer buffer for X/C transfers. 0 (an unset field) is "no
   * pointer buffer", which makes libnx send its auto buffers as A/B. */
  uint16_t pointer_buffer_size;
};

/* ------------------------------------------------------------------ */
/* Parsed request / response views (§12 "HIPC"/"CMIF").                */
/* ------------------------------------------------------------------ */

/* HIPC message types (libnx CmifCommandType / TipcCommandType). REQUEST
 * is dispatched and CLOSE is accepted; every other value is recognised and
 * rejected (see header comment). */
typedef enum IPC_Message_Type {
  IPC_MESSAGE_TYPE_INVALID = 0,
  IPC_MESSAGE_TYPE_LEGACY_REQUEST = 1,
  IPC_MESSAGE_TYPE_CLOSE = 2,
  IPC_MESSAGE_TYPE_LEGACY_CONTROL = 3,
  IPC_MESSAGE_TYPE_REQUEST = 4,
  IPC_MESSAGE_TYPE_CONTROL = 5,
  IPC_MESSAGE_TYPE_REQUEST_WITH_CONTEXT = 6,
  IPC_MESSAGE_TYPE_CONTROL_WITH_CONTEXT = 7,
  IPC_MESSAGE_TYPE_TIPC_CLOSE = 15,
  /* TIPC requests carry their command id in the type: base + id. */
  IPC_MESSAGE_TYPE_TIPC_REQUEST_BASE = 16,
} IPC_Message_Type;

/* ------------------------------------------------------------------ */
/* Wire layout (see header comment). Shared with the tests.           */
/* ------------------------------------------------------------------ */

#define IPC_HIPC_HEADER_BYTES 8u
#define IPC_HIPC_SPECIAL_HEADER_BYTES 4u
#define IPC_HIPC_PID_BYTES 8u
#define IPC_HIPC_HANDLE_BYTES 4u
#define IPC_HIPC_DATA_WORD_BYTES 4u

/* Header word 0. */
#define IPC_HIPC_TYPE_MASK 0xFFFFu
#define IPC_HIPC_NUM_X_SHIFT 16u /* send statics */
#define IPC_HIPC_NUM_A_SHIFT 20u /* send buffers */
#define IPC_HIPC_NUM_B_SHIFT 24u /* recv buffers */
#define IPC_HIPC_NUM_W_SHIFT 28u /* exchange buffers */
#define IPC_HIPC_DESCRIPTOR_COUNT_MASK 0xFu

/* Header word 1. */
#define IPC_HIPC_NUM_DATA_WORDS_MASK 0x3FFu
#define IPC_HIPC_RECV_STATIC_MODE_SHIFT 10u
#define IPC_HIPC_RECV_STATIC_MODE_MASK 0xFu
#define IPC_HIPC_HAS_SPECIAL_HEADER_BIT (1u << 31)

/* Special header. */
#define IPC_HIPC_SEND_PID_BIT 1u
#define IPC_HIPC_NUM_COPY_HANDLES_SHIFT 1u
#define IPC_HIPC_NUM_MOVE_HANDLES_SHIFT 5u
#define IPC_HIPC_HANDLE_COUNT_MASK 0xFu

/* CMIF header, at the first IPC_CMIF_ALIGN boundary of the raw data. */
#define IPC_CMIF_ALIGN 16u
#define IPC_CMIF_PADDING_BYTES 16u /* alignment reserve counted in num_data_words */
#define IPC_CMIF_HEADER_BYTES 16u
#define IPC_CMIF_MAGIC_OFFSET 0u
#define IPC_CMIF_VERSION_OFFSET 4u
#define IPC_CMIF_COMMAND_ID_OFFSET 8u /* request */
#define IPC_CMIF_RESULT_OFFSET 8u     /* response */
#define IPC_CMIF_TOKEN_OFFSET 12u
#define IPC_CMIF_MAGIC_SFCI 0x49434653u /* "SFCI" read little-endian */
#define IPC_CMIF_MAGIC_SFCO 0x4F434653u /* "SFCO" read little-endian */

/* Domains (v3.53, IPC-2). Checked against libnx's sf/cmif.h
 * (CmifDomainInHeader, CmifDomainOutHeader, cmifMakeRequest,
 * cmifMakeCloseRequest, cmifParseResponse). On a domain session a request
 * carries a 16-byte domain header at the aligned start of the raw data:
 *   byte 0 type (1 SendMessage, 2 Close), byte 1 number of input objects,
 *   bytes 2-3 payload size (the CMIF header plus the command's data),
 *   word 1 target object id, word 2 padding, word 3 token.
 * The CMIF header and data follow; the input object ids (one word each)
 * follow the payload. A domain Close carries the domain header only.
 * Responses carry a 16-byte domain header (word 0: number of output
 * objects), then SFCO and the output, then the output object ids right
 * after the output. Control messages are never domain-wrapped. */
#define IPC_CMIF_DOMAIN_HEADER_BYTES 16u
#define IPC_CMIF_DOMAIN_TYPE_OFFSET 0u
#define IPC_CMIF_DOMAIN_NUM_IN_OBJECTS_OFFSET 1u
#define IPC_CMIF_DOMAIN_DATA_SIZE_OFFSET 2u
#define IPC_CMIF_DOMAIN_OBJECT_ID_OFFSET 4u
#define IPC_CMIF_DOMAIN_NUM_OUT_OBJECTS_OFFSET 0u /* response */
#define IPC_CMIF_DOMAIN_OBJECT_ID_BYTES 4u
#define IPC_CMIF_DOMAIN_SEND_MESSAGE 1u
#define IPC_CMIF_DOMAIN_CLOSE 2u
/* Input objects one request can name. libnx sends at most 8. */
#define IPC_MAX_IN_OBJECTS 8u

/* Control request ids (libnx's cmif*CurrentObject* helpers). */
#define IPC_CONTROL_CONVERT_TO_DOMAIN 0u
#define IPC_CONTROL_COPY_FROM_DOMAIN 1u
#define IPC_CONTROL_CLONE 2u
#define IPC_CONTROL_QUERY_POINTER_BUFFER_SIZE 3u
#define IPC_CONTROL_CLONE_EX 4u

/* Buffer descriptors (v3.52, IPC-1). Checked against libnx's sf/hipc.h
 * (HipcStaticDescriptor, HipcBufferDescriptor, HipcRecvListEntry,
 * hipcMakeRequest):
 *   X (send static):  2 words. word0: index [5:0], address bits 41:36
 *                     [11:6], address bits 35:32 [15:12], size [31:16];
 *                     word1: address bits 31:0.
 *   A/B/W (buffer):   3 words. size bits 31:0; address bits 31:0;
 *                     word2: mode [1:0], address bits 57:36 [23:2],
 *                     size bits 35:32 [27:24], address bits 35:32 [31:28].
 *   C (receive list): 2 words after the raw data. address bits 31:0;
 *                     word1: address bits 47:32 [15:0], size [31:16].
 * The receive list's length comes from word 1's recv_static_mode: 0 is
 * none, 2 + n is n entries. 2 alone is libnx's HIPC_AUTO_RECV_STATIC,
 * which libnx's client never sends; Voland reads it as one entry. 1 is
 * not produced by libnx and is rejected. */
#define IPC_HIPC_X_DESCRIPTOR_BYTES 8u
#define IPC_HIPC_BUFFER_DESCRIPTOR_BYTES 12u
#define IPC_HIPC_RECV_LIST_ENTRY_BYTES 8u
#define IPC_HIPC_MAX_DESCRIPTORS IPC_HIPC_DESCRIPTOR_COUNT_MASK /* 15 per kind */
#define IPC_HIPC_RECV_STATIC_MODE_AUTO 2u /* modes above it: mode - 2 entries */
#define IPC_HIPC_MAX_RECV_LIST_ENTRIES (IPC_HIPC_RECV_STATIC_MODE_MASK - IPC_HIPC_RECV_STATIC_MODE_AUTO)

#define IPC_HIPC_X_INDEX_MASK 0x3Fu
#define IPC_HIPC_X_ADDRESS_HIGH_SHIFT 6u  /* in word 0 */
#define IPC_HIPC_X_ADDRESS_HIGH_MASK 0x3Fu
#define IPC_HIPC_X_ADDRESS_HIGH_POS 36u   /* in the address */
#define IPC_HIPC_X_ADDRESS_MID_SHIFT 12u
#define IPC_HIPC_X_ADDRESS_MID_MASK 0xFu
#define IPC_HIPC_X_ADDRESS_MID_POS 32u
#define IPC_HIPC_X_SIZE_SHIFT 16u
#define IPC_HIPC_X_SIZE_MASK 0xFFFFu

#define IPC_HIPC_BUFFER_MODE_MASK 0x3u
#define IPC_HIPC_BUFFER_ADDRESS_HIGH_SHIFT 2u
#define IPC_HIPC_BUFFER_ADDRESS_HIGH_MASK 0x3FFFFFu
#define IPC_HIPC_BUFFER_ADDRESS_HIGH_POS 36u
#define IPC_HIPC_BUFFER_SIZE_HIGH_SHIFT 24u
#define IPC_HIPC_BUFFER_SIZE_HIGH_MASK 0xFu
#define IPC_HIPC_BUFFER_SIZE_HIGH_POS 32u
#define IPC_HIPC_BUFFER_ADDRESS_MID_SHIFT 28u
#define IPC_HIPC_BUFFER_ADDRESS_MID_MASK 0xFu
#define IPC_HIPC_BUFFER_ADDRESS_MID_POS 32u

#define IPC_HIPC_RECV_ADDRESS_HIGH_MASK 0xFFFFu
#define IPC_HIPC_RECV_ADDRESS_HIGH_POS 32u
#define IPC_HIPC_RECV_SIZE_SHIFT 16u
#define IPC_HIPC_RECV_SIZE_MASK 0xFFFFu

/* One buffer the guest described. `gva` is a guest address and untrusted:
 * services reach the bytes only through ipc_buffer_read/ipc_buffer_write
 * (vmm underneath, CLAUDE.md rule 3). `aux` is the X descriptor's index or
 * the A/B/W descriptor's mode; 0 for C. A zero `gva` with zero `size` is
 * libnx's "no buffer" and is valid. */
typedef struct IPC_Buffer {
  uint64_t gva;
  uint64_t size;
  uint32_t aux;
} IPC_Buffer;

typedef struct IPC_Request {
  /* REQUEST, CONTROL or CLOSE; the WithContext types parse as REQUEST and
   * CONTROL (the context token is ignored). */
  IPC_Message_Type type;
  uint32_t command_id;   /* CMIF command or Control request id; 0 for CLOSE */

  /* Domain sessions only (v3.53): the domain header's type
   * (IPC_CMIF_DOMAIN_SEND_MESSAGE or _CLOSE) and target object, and the
   * input objects the request names. 0 / 0 / none otherwise. svc_ipc.c
   * resolves each id into `in_objects` before dispatch. */
  uint32_t domain_type;
  uint32_t object_id;
  uint32_t in_object_ids[IPC_MAX_IN_OBJECTS];
  uint32_t in_object_count;
  Service_Object in_objects[IPC_MAX_IN_OBJECTS];

  bool has_pid;          /* HIPC special header's send_pid bit */
  /* Valid iff has_pid. ipc_request_parse stores the guest's own 8 bytes;
   * svc_ipc.c overwrites them with the kernel's process id
   * (process.h's Process.process_id) before dispatch, as Horizon does in
   * transit, so a service always reads the real pid. */
  uint64_t pid;
  const uint8_t *data;   /* payload after the CMIF header, `data_size`
                          * bytes; points into the caller's own local copy
                          * of the command buffer (svc_ipc.c) - valid only
                          * for the parse/dispatch/write call chain's
                          * duration, never retained past it. NULL for
                          * CLOSE. */
  uint32_t data_size;    /* up to the end of the declared raw data section;
                          * may exceed the command's own payload by libnx's
                          * halfword/word rounding */

  /* Handles the guest sent, as the guest's own handle values. svc_ipc.c
   * checks each names a live object before dispatch; a service resolves
   * them through the handle table. Moved handles leave the guest's table
   * once the request is delivered (svc_ipc.h). */
  uint32_t copy_handles[IPC_HIPC_HANDLE_COUNT_MASK];
  uint32_t copy_handle_count;
  uint32_t move_handles[IPC_HIPC_HANDLE_COUNT_MASK];
  uint32_t move_handle_count;

  IPC_Buffer x_buffers[IPC_HIPC_MAX_DESCRIPTORS]; /* send statics */
  uint32_t x_count;
  IPC_Buffer a_buffers[IPC_HIPC_MAX_DESCRIPTORS]; /* send (guest -> service) */
  uint32_t a_count;
  IPC_Buffer b_buffers[IPC_HIPC_MAX_DESCRIPTORS]; /* receive (service -> guest) */
  uint32_t b_count;
  IPC_Buffer w_buffers[IPC_HIPC_MAX_DESCRIPTORS]; /* exchange (both ways) */
  uint32_t w_count;
  IPC_Buffer c_buffers[IPC_HIPC_MAX_RECV_LIST_ENTRIES]; /* receive list */
  uint32_t c_count;

  /* For ipc_buffer_read/write. Set by svc_ipc.c; NULL straight out of
   * ipc_request_parse, which stays vmm-free. */
  VMM_Context *vmm;
} IPC_Request;

/* Copies `size` bytes at `offset` within `buffer` out of guest memory.
 * HLE_RESULT_SUCCESS, or InvalidCurrentMemory (hle.h) if the range runs
 * past the buffer, the request has no vmm, or a page is not readable. */
HLE_Service_Result ipc_buffer_read(const IPC_Request *req, const IPC_Buffer *buffer,
                                   uint64_t offset, void *dst, uint64_t size);
/* The same, into guest memory; pages must be writable. */
HLE_Service_Result ipc_buffer_write(const IPC_Request *req, const IPC_Buffer *buffer,
                                    uint64_t offset, const void *src, uint64_t size);

/* Response limits (v3.52). With every out handle in use, the header,
 * special header, handles, CMIF padding, SFCO header and a full data area
 * still fit the 0x100-byte command buffer; ipc_response_write checks it. */
#define IPC_MAX_OUT_OBJECTS 8u
#define IPC_MAX_OUT_COPY_HANDLES 8u
#define IPC_MAX_OUT_DATA_BYTES 0x40u

/* A kernel object the guest receives a new handle to (a copy handle).
 * `object` is the slot in that kind's storage. */
typedef struct IPC_Out_Handle {
  Kernel_Object_Kind kind;
  uint32_t object;
} IPC_Out_Handle;

typedef struct IPC_Response {
  HLE_Service_Result result; /* becomes the response's SFCO Result */
  Service_Object out_objects[IPC_MAX_OUT_OBJECTS];
  uint32_t out_object_count; /* <= IPC_MAX_OUT_OBJECTS; svc_ipc.c opens a
                              * session per entry and allocates the real
                              * guest handles ipc_response_write serialises */
  IPC_Out_Handle copy_handles[IPC_MAX_OUT_COPY_HANDLES];
  uint32_t copy_handle_count;
  uint8_t data[IPC_MAX_OUT_DATA_BYTES]; /* after the SFCO header */
  uint32_t data_size;
} IPC_Response;

/* Appends `object` to `res` as a handle the guest will receive. False (res
 * unchanged) if IPC_MAX_OUT_OBJECTS is already reached - a command-handler
 * bug, not a guest-triggerable condition. */
bool ipc_response_add_move_object(IPC_Response *res, Service_Object object);
/* Appends a copy handle to (kind, object). Only readable events are
 * delivered so far (svc_ipc.c); false if the kind is anything else or the
 * cap is reached. */
bool ipc_response_add_copy_handle(IPC_Response *res, Kernel_Object_Kind kind, uint32_t object);
/* Appends `size` bytes to the response's data. False (res unchanged) if
 * they would not fit IPC_MAX_OUT_DATA_BYTES. */
bool ipc_response_add_data(IPC_Response *res, const void *bytes, uint32_t size);

/* ------------------------------------------------------------------ */
/* Session table - see "KNOWN SIMPLIFICATION" above.                   */
/* ------------------------------------------------------------------ */

#define IPC_MAX_SESSIONS ((uint32_t)32)

/* ipc_session_alloc's "every slot is in use". */
#define IPC_NO_SESSION ((uint32_t)0xFFFFFFFF)

typedef struct IPC_Session {
  Service_Object object;
  /* Set by a CLOSE message: the server end is gone, so every later request
   * fails with the kernel's ConnectionClosed. The handle itself stays
   * open until CloseHandle, as on real Horizon. */
  bool server_closed;
  /* The IPC_Domain_Table slot this session talks to after
   * ConvertCurrentObjectToDomain, or IPC_NO_DOMAIN. Sessions cloned from
   * a domain session share its domain (v3.53). */
  uint32_t domain;
} IPC_Session;

typedef struct IPC_Session_Table {
  IPC_Session sessions[IPC_MAX_SESSIONS];
  bool in_use[IPC_MAX_SESSIONS];
} IPC_Session_Table;

void ipc_session_table_init(IPC_Session_Table *table);

/* A fresh session bound to `object`, lowest free slot first: its slot
 * index, or IPC_NO_SESSION if every slot is in use (svc_ipc.c reports
 * that to the guest as HLE_RESULT_OUT_OF_SESSIONS). */
uint32_t ipc_session_alloc(IPC_Session_Table *table, Service_Object object);

/* The session in `slot`; NULL if the slot is out of range or free. */
IPC_Session *ipc_session_at(IPC_Session_Table *table, uint32_t slot);

/* Frees `slot`. False (table unchanged) if it was not in use. The
 * caller releases the session's domain reference first (svc_ipc.h). */
bool ipc_session_free(IPC_Session_Table *table, uint32_t slot);

/* ------------------------------------------------------------------ */
/* Domain table (v3.53, IPC-2).                                         */
/* ------------------------------------------------------------------ */

/* A domain is a table of service objects shared by every session that
 * talks to it; it lives while any of them is open. Object ids are 1-based
 * (0 means "not a domain request" on the wire), lowest free first. */
#define IPC_MAX_DOMAINS ((uint32_t)16)
#define IPC_MAX_DOMAIN_OBJECTS ((uint32_t)64)
#define IPC_NO_DOMAIN ((uint32_t)0xFFFFFFFF)
#define IPC_NO_OBJECT_ID ((uint32_t)0)

typedef struct IPC_Domain {
  Service_Object objects[IPC_MAX_DOMAIN_OBJECTS]; /* id n is objects[n - 1] */
  bool live[IPC_MAX_DOMAIN_OBJECTS];
  uint32_t session_refs;
} IPC_Domain;

typedef struct IPC_Domain_Table {
  IPC_Domain domains[IPC_MAX_DOMAINS];
  bool in_use[IPC_MAX_DOMAINS];
} IPC_Domain_Table;

void ipc_domain_table_init(IPC_Domain_Table *table);
/* A fresh, empty domain with one session reference: its slot, or
 * IPC_NO_DOMAIN if every slot is in use. */
uint32_t ipc_domain_alloc(IPC_Domain_Table *table);
/* One more session reference. False if `domain` is not in use. */
bool ipc_domain_ref(IPC_Domain_Table *table, uint32_t domain);
/* Drops one session reference; the domain and every object in it go
 * once none is left. False if `domain` is not in use. */
bool ipc_domain_unref(IPC_Domain_Table *table, uint32_t domain);
/* Adds `object`: its id, or IPC_NO_OBJECT_ID if the domain is full or not
 * in use. */
uint32_t ipc_domain_add_object(IPC_Domain_Table *table, uint32_t domain, Service_Object object);
/* The object `id` names; NULL if the domain or the id is not live. */
Service_Object *ipc_domain_object(IPC_Domain_Table *table, uint32_t domain, uint32_t id);
/* Removes object `id`. False if it was not live. */
bool ipc_domain_remove_object(IPC_Domain_Table *table, uint32_t domain, uint32_t id);

/* ------------------------------------------------------------------ */
/* Protocol functions. Pure: no vmm, no TLS, no session table. Operate   */
/* on a caller-owned command-buffer-sized copy (svc_ipc.c owns the real   */
/* vmm_read_block/vmm_write_block trip) - directly unit-testable per      */
/* CLAUDE.md's SVC-path-test mandate without a CPU backend at all.        */
/* ------------------------------------------------------------------ */

/* Parses a HIPC+CMIF request out of `buffer`
 * (TLS_IPC_COMMAND_BUFFER_BYTES bytes). See header comment for the exact
 * supported subset. A CLOSE message parses to `out->type ==
 * IPC_MESSAGE_TYPE_CLOSE` with no CMIF header read; its handles and
 * descriptors are still parsed. `is_domain` is the session's state: a
 * REQUEST on a domain session is read through its domain header (v3.53),
 * and a domain Close parses as REQUEST with `domain_type` CLOSE and no
 * CMIF header.
 *   RESULT_INVALID_ARGUMENT  NULL buffer/out, or buffer_size !=
 *                            TLS_IPC_COMMAND_BUFFER_BYTES
 *   RESULT_NOT_IMPLEMENTED   type is a legacy or TIPC type,
 *                            recv_static_mode is 1, the raw data is not
 *                            SFCI, or the domain header's type is
 *                            neither SendMessage nor Close
 *   RESULT_MEMORY_FAULT      the descriptors, the declared raw data
 *                            section or the receive list run past
 *                            `buffer_size`, or the raw data is too short
 *                            to hold the aligned CMIF header (a malformed
 *                            guest message, not a vmm fault - name kept
 *                            for the same "out of bounds" meaning) */
Error ipc_request_parse(const uint8_t *buffer, uint32_t buffer_size, bool is_domain,
                        IPC_Request *out);

/* Dispatches `req` to `object->interface`'s command table (bsearch on
 * command_id). Unknown command id: `res->result` set to
 * HLE_RESULT_NOT_IMPLEMENTED, out_object_count 0 - the caller (svc_ipc.c)
 * is the one with trace-buffer/log access, per §12's unimplemented-
 * surface policy, so logging happens there, not here. */
void ipc_dispatch(Service_Object *object, const IPC_Request *req, IPC_Response *res);

/* Writes `res` as a CMIF response (SFCO + Result, then res->data, plus
 * copy and move handles) into `buffer` (TLS_IPC_COMMAND_BUFFER_BYTES
 * bytes). The HIPC type field is written as 0: libnx's
 * hipcParseResponse/cmifParseResponse never read it. `copy_handles[i]`
 * and `out_handles[i]` are the real guest handles already allocated
 * (svc_ipc.c) for `res->copy_handles[i]` and `res->out_objects[i]`; this
 * function only serialises, it never opens anything itself.
 * With `is_domain` (v3.53) the response is a domain response: moved
 * objects are not handles but `object_ids[i]` (already added to the
 * domain) after the output, so `out_handle_count` must be 0.
 *   RESULT_INVALID_ARGUMENT  NULL buffer/res, buffer_size !=
 *                            TLS_IPC_COMMAND_BUFFER_BYTES, a handle count
 *                            that differs from the response's, or
 *                            res->data_size over IPC_MAX_OUT_DATA_BYTES */
Error ipc_response_write(uint8_t *buffer, uint32_t buffer_size, const IPC_Response *res,
                         const uint32_t *copy_handles, uint32_t copy_handle_count,
                         const uint32_t *out_handles, uint32_t out_handle_count,
                         const uint32_t *object_ids, bool is_domain);

#endif /* SWITCH_HLE_KERNEL_IPC_H */
