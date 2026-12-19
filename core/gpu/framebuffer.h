/**
 * Framebuffer slots: the Phase 3 frame handoff from the CPU worker to the
 * GPU worker (docs/DESIGN.md section 6, "Frame handoff: double-buffered,
 * pipelined"). The region is the layout's `framebuffer_slot_base`
 * (common/layout.h); nothing here hardcodes an address in linear memory.
 *
 * Wire layout, little-endian, from the region base:
 *   +0    publish counter (u32, atomic): frames published by the CPU side
 *   +4    consume counter (u32, atomic): the publish value the GPU side
 *         last presented (it stores what it read, it never increments)
 *   +8    slot metadata x2, FRAMEBUFFER_META_BYTES each:
 *           +0 width, +4 height, +8 stride in bytes, +12 format
 *   +FRAMEBUFFER_SLOT0_OFFSET   slot 0 pixels
 *   +FRAMEBUFFER_SLOT1_OFFSET   slot 1 pixels
 *
 * Frame N (counting from 0) goes into slot N % 2. Rows are stored packed:
 * a slot's stride is width * bytes per pixel, whatever the source's was.
 * The publish counter is stored (release) only after the pixels and the
 * metadata, so a reader that loads it (acquire) sees a whole frame.
 *
 * A publish never waits (§6, v3.29): with two frames outstanding it
 * returns RESULT_WOULD_BLOCK and writes nothing; the caller keeps the
 * frame and tries again later.
 *
 * Phase 3 scope: pitch-linear RGBA8888 surfaces only. Block-linear
 * surfaces and the other formats arrive with vi: and the buffer queue
 * (Phase 4, §13).
 */
#ifndef SWITCH_GPU_FRAMEBUFFER_H
#define SWITCH_GPU_FRAMEBUFFER_H

#include <stdbool.h>
#include <stdint.h>

#include "common/layout.h"
#include "common/result.h"
#include "common/vmm.h"

#define FRAMEBUFFER_SLOT_COUNT 2u

/* Header offsets (§6). */
#define FRAMEBUFFER_PUBLISH_OFFSET 0u
#define FRAMEBUFFER_CONSUME_OFFSET 4u
#define FRAMEBUFFER_META_OFFSET 8u
#define FRAMEBUFFER_META_BYTES 16u
#define FRAMEBUFFER_META_WIDTH_OFFSET 0u
#define FRAMEBUFFER_META_HEIGHT_OFFSET 4u
#define FRAMEBUFFER_META_STRIDE_OFFSET 8u
#define FRAMEBUFFER_META_FORMAT_OFFSET 12u
#define FRAMEBUFFER_SLOT0_OFFSET ((uint32_t)LAYOUT_FRAMEBUFFER_HEADER_BYTES)
#define FRAMEBUFFER_SLOT1_OFFSET \
  ((uint32_t)(LAYOUT_FRAMEBUFFER_HEADER_BYTES + LAYOUT_FRAMEBUFFER_SLOT_BYTES))

#define FRAMEBUFFER_MAX_WIDTH ((uint32_t)LAYOUT_FRAMEBUFFER_MAX_WIDTH)
#define FRAMEBUFFER_MAX_HEIGHT ((uint32_t)LAYOUT_FRAMEBUFFER_MAX_HEIGHT)

/* Metadata format values (wire values: the GPU worker reads them). */
typedef enum Framebuffer_Format {
  FRAMEBUFFER_FORMAT_NONE = 0,     /* slot never written */
  FRAMEBUFFER_FORMAT_RGBA8888 = 1, /* R, G, B, A bytes in that order */
} Framebuffer_Format;

#define FRAMEBUFFER_RGBA8888_BYTES_PER_PIXEL 4u

/* One slot's metadata, decoded from the wire. */
typedef struct Framebuffer_Slot_Info {
  uint32_t width;
  uint32_t height;
  uint32_t stride_bytes;
  uint32_t format; /* Framebuffer_Format */
} Framebuffer_Slot_Info;

/* True when a publish would not block: publish - consume < 2. Requires
 * layout_create(). */
bool framebuffer_slot_free(void);

/* Copies a pitch-linear surface at guest VA `guest_va` (rows
 * `stride_bytes` apart) into the next slot through `vmm`, writes the
 * slot's metadata, then publishes it and wakes waiters on the publish
 * word (memory.atomic.notify on web; nothing natively).
 *
 * RESULT_INVALID_ARGUMENT: no layout, a zero or oversized dimension, a
 * stride shorter than a row, or a format other than RGBA8888.
 * RESULT_WOULD_BLOCK: two frames are outstanding.
 * RESULT_MEMORY_FAULT: some source byte is not mapped readable.
 * Every failure leaves the region exactly as it was. */
Error framebuffer_publish_from_guest(VMM_Context *vmm, uint64_t guest_va, uint32_t width,
                                     uint32_t height, uint32_t stride_bytes,
                                     Framebuffer_Format format);

/* The counters and one slot's metadata, for tests and native consumers.
 * `slot` must be below FRAMEBUFFER_SLOT_COUNT. */
uint32_t framebuffer_publish_count(void);
uint32_t framebuffer_consume_count(void);
Framebuffer_Slot_Info framebuffer_slot_info(uint32_t slot);
const uint8_t *framebuffer_slot_pixels(uint32_t slot);

/* The consumer's side of §6, for native consumers and tests: store the
 * publish value that was read and presented. */
void framebuffer_store_consume(uint32_t presented_publish_value);

/* Zeroes the header (counters and metadata), as layout_create does at
 * boot. For tests between cases. */
void framebuffer_reset(void);

#endif /* SWITCH_GPU_FRAMEBUFFER_H */
