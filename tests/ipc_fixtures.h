/**
 * IPC wire fixtures independent of core/hle/kernel/ipc.{h,c}.
 *
 * Requests: the exact command buffers libnx builds, traced by hand from
 * switchbrew/libnx b156b47 (sf/hipc.h hipcMakeRequest, sf/cmif.h
 * cmifMakeRequest/cmifMakeCloseRequest, sf/service.h serviceDispatchIn/
 * serviceClose, sf/tipc.h tipcMakeRequest, services/sm.c). libnx never
 * clears the TLS buffer and never writes the pid field or the padding in
 * front of the CMIF header, so every byte it does not write is
 * FIXTURE_FILL_BYTE here: a parser that depends on zeroed padding fails.
 * Each value is written as a literal with the libnx arithmetic beside it,
 * not computed from ipc.h's constants, so a wrong constant there cannot
 * also make the fixture wrong.
 *
 * Responses: fixture_libnx_read_response() is the reading half of libnx
 * (hipcParseResponse + cmifParseResponse, non-domain), transcribed from
 * libnx's own bitfield structs with literal offsets for the same reason.
 * A Voland response that this reader accepts is one libnx accepts.
 */
#ifndef VOLAND_TESTS_IPC_FIXTURES_H
#define VOLAND_TESTS_IPC_FIXTURES_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#define FIXTURE_IPC_BUFFER_BYTES 0x100u /* libnx: the TLS command buffer */
#define FIXTURE_FILL_BYTE 0xAAu
#define FIXTURE_FILL_WORD 0xAAAAAAAAu

typedef struct Fixture_IPC_Word {
  uint32_t offset;
  uint32_t value;
} Fixture_IPC_Word;

typedef struct Fixture_IPC_Message {
  const char *name;
  const Fixture_IPC_Word *words;
  uint32_t word_count;
} Fixture_IPC_Message;

/* sm RegisterClient over CMIF: _smCmifCmdInPid(0) ->
 * serviceDispatchIn(cmd 0, u64 pid_placeholder = 0, .in_send_pid = true).
 *   cmifMakeRequest: actual_size = 16 (pad) + 16 (CmifInHeader) + 8 = 40,
 *   num_data_words = 10. hipcMakeRequest: special header (send_pid), pid
 *   slot skipped unwritten, data_words at 8 + 4 + 8 = 0x14. CMIF header
 *   at align16(0x14) = 0x20; payload at 0x30; section ends 0x14 + 40 =
 *   0x3C. */
static const Fixture_IPC_Word k_fixture_register_client_words[] = {
    {0x00, 0x00000004u}, /* type = CmifCommandType_Request (4), no descriptors */
    {0x04, 0x8000000Au}, /* num_data_words = 10, has_special_header */
    {0x08, 0x00000001u}, /* send_pid = 1, no handles */
    /* 0x0C..0x13: pid slot, left as fill by libnx (the kernel stamps it) */
    /* 0x14..0x1F: alignment padding, fill */
    {0x20, 0x49434653u}, /* "SFCI" */
    {0x24, 0x00000000u}, /* version 0 (no context) */
    {0x28, 0x00000000u}, /* command_id 0 = RegisterClient */
    {0x2C, 0x00000000u}, /* token 0 */
    {0x30, 0x00000000u}, /* pid_placeholder, low */
    {0x34, 0x00000000u}, /* pid_placeholder, high */
};
#define FIXTURE_REGISTER_CLIENT_DATA_OFFSET 0x30u
#define FIXTURE_REGISTER_CLIENT_DATA_END 0x3Cu

/* sm GetServiceHandle("fsp-srv") over CMIF: smGetServiceOriginal ->
 * serviceDispatchIn(cmd 1, u64 name, .out_handle_attrs = { HipcMove }).
 *   actual_size = 16 + 16 + 8 = 40, num_data_words = 10; no special
 *   header, data_words at 8; CMIF header at align16(8) = 0x10; name at
 *   0x20; section ends 8 + 40 = 0x30. */
static const Fixture_IPC_Word k_fixture_get_service_fsp_words[] = {
    {0x00, 0x00000004u}, /* type = Request */
    {0x04, 0x0000000Au}, /* num_data_words = 10 */
    /* 0x08..0x0F: alignment padding, fill */
    {0x10, 0x49434653u}, /* "SFCI" */
    {0x14, 0x00000000u}, /* version */
    {0x18, 0x00000001u}, /* command_id 1 = GetServiceHandle */
    {0x1C, 0x00000000u}, /* token */
    {0x20, 0x2D707366u}, /* "fsp-" */
    {0x24, 0x00767273u}, /* "srv\0" */
};
#define FIXTURE_GET_SERVICE_DATA_OFFSET 0x20u
#define FIXTURE_GET_SERVICE_DATA_END 0x30u

/* serviceClose on an owned, non-domain session: cmifMakeCloseRequest(base,
 * 0) -> hipcMakeRequestInline(.type = CmifCommandType_Close). */
static const Fixture_IPC_Word k_fixture_close_words[] = {
    {0x00, 0x00000002u}, /* type = Close (2) */
    {0x04, 0x00000000u}, /* no data words, no special header */
};

/* RegisterClient over TIPC, as sm.c's _smTipcCmdInPid(0) would send it:
 * tipcMakeRequest(type = 0 + 16, data_size 0, send_pid). No SFCI. */
static const Fixture_IPC_Word k_fixture_tipc_register_client_words[] = {
    {0x00, 0x00000010u}, /* type = 16 + command 0 */
    {0x04, 0x80000000u}, /* no data words, has_special_header */
    {0x08, 0x00000001u}, /* send_pid */
};

/* A request using every descriptor kind, laid out the way libnx's
 * hipcMakeRequest/hipcCalcRequestLayout lay one out (sf/hipc.h): header,
 * special header, pid slot, copy handles, move handles, X, A, B, W, raw
 * data, receive list. Descriptor words packed by hand from libnx's
 * bitfield structs (hipcMakeSendStatic, hipcMakeBuffer,
 * hipcMakeRecvStatic), not from ipc.h:
 *   X index 5, address 0x2A5DEADBEE0, size 0x123
 *   A mode 1 (NonSecure), address 0x3FFFFC0001000, size 0x900000040
 *   B mode 3 (NonDevice), address 0x712345000, size 0x200
 *   W mode 0, address 0x100003000, size 0x10
 *   C address 0xBEEF00002000, size 0x80 (recv_static_mode 3 = 1 entry)
 *   raw data at 0x48 (10 words: padding, CMIF header at 0x50, 8-byte
 *   payload at 0x60), ending at 0x70, where the receive list starts. */
static const Fixture_IPC_Word k_fixture_all_descriptors_words[] = {
    {0x00, 0x11110004u}, /* Request; 1 X, 1 A, 1 B, 1 W */
    {0x04, 0x80000C0Au}, /* 10 data words, recv_static_mode 3, special header */
    {0x08, 0x00000023u}, /* send_pid, 1 copy handle, 1 move handle */
    /* 0x0C..0x13: pid slot, fill */
    {0x14, 0x00018001u}, /* copy handle */
    {0x18, 0x00028002u}, /* move handle */
    {0x1C, 0xF1235AA5u}, /* X: index 0x25, address 41:36 = 0x2A, 35:32 = 5, size 0xF123 */
    {0x20, 0xDEADBEE0u}, /* X: address 31:0 */
    {0x24, 0x00000040u}, /* A: size 31:0 */
    {0x28, 0xC0001000u}, /* A: address 31:0 */
    {0x2C, 0xF900FFFDu}, /* A: mode 1, address 57:36 = 0x3FFF, size 35:32 = 9, address 35:32 = 0xF */
    {0x30, 0x00000200u}, /* B: size */
    {0x34, 0x12345000u}, /* B: address 31:0 */
    {0x38, 0x70000003u}, /* B: mode 3, address 35:32 = 7 */
    {0x3C, 0x00000010u}, /* W: size */
    {0x40, 0x00003000u}, /* W: address 31:0 */
    {0x44, 0x10000000u}, /* W: mode 0, address 35:32 = 1 */
    /* 0x48..0x4F: alignment padding, fill */
    {0x50, 0x49434653u}, /* "SFCI" */
    {0x54, 0x00000000u}, /* version */
    {0x58, 0x0000002Au}, /* command_id 42 */
    {0x5C, 0x00000000u}, /* token */
    {0x60, 0x11223344u}, /* payload */
    {0x64, 0x55667788u},
    {0x70, 0x00002000u}, /* C: address 31:0 */
    {0x74, 0x0080BEEFu}, /* C: address 47:32 = 0xBEEF, size 0x80 */
};
#define FIXTURE_ALL_DESCRIPTORS_DATA_OFFSET 0x60u
#define FIXTURE_ALL_DESCRIPTORS_DATA_END 0x70u

#define FIXTURE_COUNT(a) ((uint32_t)(sizeof(a) / sizeof((a)[0])))

static const Fixture_IPC_Message k_fixture_register_client = {
    "RegisterClient (CMIF)", k_fixture_register_client_words,
    FIXTURE_COUNT(k_fixture_register_client_words)};
static const Fixture_IPC_Message k_fixture_get_service_fsp = {
    "GetServiceHandle fsp-srv (CMIF)", k_fixture_get_service_fsp_words,
    FIXTURE_COUNT(k_fixture_get_service_fsp_words)};
static const Fixture_IPC_Message k_fixture_close = {
    "Close (CMIF)", k_fixture_close_words, FIXTURE_COUNT(k_fixture_close_words)};
static const Fixture_IPC_Message k_fixture_all_descriptors = {
    "every descriptor kind (CMIF)", k_fixture_all_descriptors_words,
    FIXTURE_COUNT(k_fixture_all_descriptors_words)};
/* A domain request (v3.53): libnx's cmifMakeRequest with object_id 3,
 * request_id 7, 8 bytes of data and two input objects (ids 5 and 6), no
 * handles, no buffers.
 *   actual_size = 16 (pad) + 16 (CmifDomainInHeader) + 2 * 4 (objects)
 *               + 16 (CmifInHeader) + 8 = 64 -> num_data_words 16.
 *   data words start at 0x08; cmifGetAlignedDataStart -> 0x10, where the
 *   domain header sits; CmifInHeader at 0x20, data at 0x30, the object
 *   ids right after the payload (data_size = 16 + 8) at 0x38. */
static const Fixture_IPC_Word k_fixture_domain_request_words[] = {
    {0x00, 0x00000004u}, /* type Request */
    {0x04, 0x00000010u}, /* num_data_words 16 */
    {0x10, 0x00180201u}, /* type SendMessage, 2 input objects, data_size 0x18 */
    {0x14, 0x00000003u}, /* object_id */
    {0x18, 0x00000000u}, /* padding */
    {0x1C, 0x00000000u}, /* token */
    {0x20, 0x49434653u}, /* "SFCI" */
    {0x24, 0x00000000u},
    {0x28, 0x00000007u}, /* command 7 */
    {0x2C, 0x00000000u},
    {0x30, 0xAABBCCDDu}, /* payload */
    {0x34, 0x11223344u},
    {0x38, 0x00000005u}, /* input object ids */
    {0x3C, 0x00000006u},
};
#define FIXTURE_DOMAIN_REQUEST_DATA_OFFSET 0x30u
#define FIXTURE_DOMAIN_REQUEST_DATA_SIZE 0x08u

/* libnx's cmifMakeCloseRequest(base, 4): a Request whose raw data is the
 * padding reserve and a domain header of type Close. */
static const Fixture_IPC_Word k_fixture_domain_close_words[] = {
    {0x00, 0x00000004u}, /* type Request */
    {0x04, 0x00000008u}, /* num_data_words (16 + 16) / 4 */
    {0x10, 0x00000002u}, /* type Close */
    {0x14, 0x00000004u}, /* object_id */
    {0x18, 0x00000000u},
    {0x1C, 0x00000000u},
};

static const Fixture_IPC_Message k_fixture_domain_request = {
    "domain SendMessage (CMIF)", k_fixture_domain_request_words,
    FIXTURE_COUNT(k_fixture_domain_request_words)};
static const Fixture_IPC_Message k_fixture_domain_close = {
    "domain Close (CMIF)", k_fixture_domain_close_words,
    FIXTURE_COUNT(k_fixture_domain_close_words)};
static const Fixture_IPC_Message k_fixture_tipc_register_client = {
    "RegisterClient (TIPC)", k_fixture_tipc_register_client_words,
    FIXTURE_COUNT(k_fixture_tipc_register_client_words)};

/* Fills `buf` the way a used TLS block looks, then writes the message. */
static inline void fixture_ipc_load(uint8_t *buf, const Fixture_IPC_Message *message) {
  memset(buf, FIXTURE_FILL_BYTE, FIXTURE_IPC_BUFFER_BYTES);
  for (uint32_t i = 0; i < message->word_count; i++) {
    memcpy(buf + message->words[i].offset, &message->words[i].value, sizeof(uint32_t));
  }
}

/* --- libnx's reading side (non-domain) --- */

#define FIXTURE_MAX_HANDLES 15u /* 4-bit counts */

typedef struct Fixture_Libnx_Response {
  bool has_special_header;
  uint32_t num_data_words;
  uint32_t num_copy_handles;
  uint32_t num_move_handles;
  uint32_t copy_handles[FIXTURE_MAX_HANDLES];
  uint32_t move_handles[FIXTURE_MAX_HANDLES];
  uint32_t data_words_offset; /* hipc.data_words - base */
  uint32_t cmif_offset;       /* cmifGetAlignedDataStart(data_words, base) - base */
  uint32_t magic;
  uint32_t result;
  uint32_t payload_offset; /* the command's output: after CmifOutHeader */
  uint32_t num_out_objects; /* domain responses: CmifDomainOutHeader */
} Fixture_Libnx_Response;

static inline uint32_t fixture_read_u32(const uint8_t *buf, uint32_t offset) {
  uint32_t v;
  memcpy(&v, buf + offset, sizeof(v));
  return v;
}

/* hipcParseResponse then cmifParseResponse(is_domain = false). Returns
 * false where cmifParseResponse would return
 * LibnxError_InvalidCmifOutHeader. Like libnx, it reads neither the type
 * field nor num_data_words to locate anything. */
static inline bool fixture_libnx_read_response(const uint8_t *buf, Fixture_Libnx_Response *out) {
  memset(out, 0, sizeof(*out));
  const uint32_t word0 = fixture_read_u32(buf, 0);
  const uint32_t word1 = fixture_read_u32(buf, 4);
  const uint32_t num_statics = (word0 >> 16) & 0xFu; /* HipcHeader.num_send_statics */
  out->num_data_words = word1 & 0x3FFu;              /* HipcHeader.num_data_words */
  out->has_special_header = (word1 >> 31) != 0;      /* HipcHeader.has_special_header */
  uint32_t offset = 8;                               /* sizeof(HipcHeader) */
  if (out->has_special_header) {
    const uint32_t special = fixture_read_u32(buf, offset);
    offset += 4; /* sizeof(HipcSpecialHeader) */
    out->num_copy_handles = (special >> 1) & 0xFu;
    out->num_move_handles = (special >> 5) & 0xFu;
    if (special & 1u) offset += 8; /* pid */
  }
  for (uint32_t i = 0; i < out->num_copy_handles; i++) {
    out->copy_handles[i] = fixture_read_u32(buf, offset);
    offset += 4;
  }
  for (uint32_t i = 0; i < out->num_move_handles; i++) {
    out->move_handles[i] = fixture_read_u32(buf, offset);
    offset += 4;
  }
  offset += num_statics * 8u; /* sizeof(HipcStaticDescriptor) */
  out->data_words_offset = offset;
  out->cmif_offset = (offset + 15u) & ~15u;
  out->magic = fixture_read_u32(buf, out->cmif_offset);       /* CmifOutHeader.magic */
  out->result = fixture_read_u32(buf, out->cmif_offset + 8u); /* CmifOutHeader.result */
  out->payload_offset = out->cmif_offset + 16u;               /* sizeof(CmifOutHeader) */
  return out->magic == 0x4F434653u;                           /* CMIF_OUT_HEADER_MAGIC */
}

/* cmifParseResponse(is_domain = true): the domain header first, SFCO
 * after it, and the output object ids right after `out_size` bytes of
 * output (cmifResponseGetObject). */
static inline bool fixture_libnx_read_domain_response(const uint8_t *buf, uint32_t out_size,
                                                      Fixture_Libnx_Response *out,
                                                      uint32_t *object_ids) {
  /* The plain read looks for SFCO where the domain header is; the
   * handles and offsets it finds are still right. */
  (void)fixture_libnx_read_response(buf, out);
  const uint32_t domain = out->cmif_offset;
  out->num_out_objects = fixture_read_u32(buf, domain); /* CmifDomainOutHeader */
  const uint32_t hdr = domain + 16u;                    /* sizeof(CmifDomainOutHeader) */
  out->magic = fixture_read_u32(buf, hdr);
  out->result = fixture_read_u32(buf, hdr + 8u);
  out->payload_offset = hdr + 16u;
  for (uint32_t i = 0; i < out->num_out_objects && i < FIXTURE_MAX_HANDLES; i++) {
    object_ids[i] = fixture_read_u32(buf, out->payload_offset + out_size + 4u * i);
  }
  return out->magic == 0x4F434653u; /* CMIF_OUT_HEADER_MAGIC */
}

#endif /* VOLAND_TESTS_IPC_FIXTURES_H */
