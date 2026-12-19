/* Framebuffer slots (framebuffer.h; docs/DESIGN.md section 6). */
#include "gpu/framebuffer.h"

#include <string.h>

_Static_assert(FRAMEBUFFER_META_OFFSET + FRAMEBUFFER_SLOT_COUNT * FRAMEBUFFER_META_BYTES <=
                   LAYOUT_FRAMEBUFFER_HEADER_BYTES,
               "framebuffer metadata must fit the layout's header");
_Static_assert(LAYOUT_FRAMEBUFFER_BYTES_PER_PIXEL == FRAMEBUFFER_RGBA8888_BYTES_PER_PIXEL,
               "the layout sizes slots for RGBA8888");

static uint8_t *region(void) {
  const Memory_Layout *layout = layout_get();
  return layout ? (uint8_t *)(uintptr_t)layout->framebuffer_slot_base : NULL;
}

static uint32_t *word(uint8_t *base, uint32_t offset) {
  return (uint32_t *)(void *)(base + offset);
}

static uint32_t slot_offset(uint32_t slot) {
  return slot == 0 ? FRAMEBUFFER_SLOT0_OFFSET : FRAMEBUFFER_SLOT1_OFFSET;
}

static void put_u32(uint8_t *at, uint32_t value) {
  at[0] = (uint8_t)value;
  at[1] = (uint8_t)(value >> 8);
  at[2] = (uint8_t)(value >> 16);
  at[3] = (uint8_t)(value >> 24);
}

static uint32_t get_u32(const uint8_t *at) {
  return (uint32_t)at[0] | (uint32_t)at[1] << 8 | (uint32_t)at[2] << 16 | (uint32_t)at[3] << 24;
}

/* Every page of [gva, gva + size) mapped readable. */
static bool readable(const VMM_Context *vmm, uint64_t gva, uint64_t size) {
  if (gva + size < gva) return false;
  uint64_t at = gva;
  const uint64_t end = gva + size;
  while (at < end) {
    VMM_Region_Info info;
    if (!error_is_ok(vmm_query(vmm, at, &info)) || !info.is_mapped ||
        (info.perms & VMM_PERM_R) != VMM_PERM_R || info.base_gva + info.size <= at) {
      return false;
    }
    at = info.base_gva + info.size;
  }
  return true;
}

static void notify_publish(uint32_t *publish) {
#if defined(__EMSCRIPTEN__)
  /* Wake every waiter (the GPU worker's Atomics.waitAsync, §6). */
  (void)__builtin_wasm_memory_atomic_notify((int *)(void *)publish, UINT32_MAX);
#else
  (void)publish; /* native consumers poll the counter (voland-cli, §17) */
#endif
}

bool framebuffer_slot_free(void) {
  uint8_t *base = region();
  if (!base) return false;
  const uint32_t publish = __atomic_load_n(word(base, FRAMEBUFFER_PUBLISH_OFFSET), __ATOMIC_RELAXED);
  const uint32_t consume = __atomic_load_n(word(base, FRAMEBUFFER_CONSUME_OFFSET), __ATOMIC_ACQUIRE);
  return publish - consume < FRAMEBUFFER_SLOT_COUNT;
}

Error framebuffer_publish_from_guest(VMM_Context *vmm, uint64_t guest_va, uint32_t width,
                                     uint32_t height, uint32_t stride_bytes,
                                     Framebuffer_Format format) {
  uint8_t *base = region();
  if (!base || !vmm) return ERR(RESULT_INVALID_ARGUMENT, "framebuffer: no layout or vmm");
  if (format != FRAMEBUFFER_FORMAT_RGBA8888) {
    return ERR(RESULT_INVALID_ARGUMENT, "framebuffer: only RGBA8888 is supported");
  }
  if (width == 0 || height == 0 || width > FRAMEBUFFER_MAX_WIDTH || height > FRAMEBUFFER_MAX_HEIGHT) {
    return ERR(RESULT_INVALID_ARGUMENT, "framebuffer: surface size out of range");
  }
  const uint32_t row_bytes = width * FRAMEBUFFER_RGBA8888_BYTES_PER_PIXEL;
  if (stride_bytes < row_bytes) {
    return ERR(RESULT_INVALID_ARGUMENT, "framebuffer: stride shorter than a row");
  }
  if (!framebuffer_slot_free()) {
    return ERR(RESULT_WOULD_BLOCK, "framebuffer: two frames outstanding");
  }
  const uint64_t span = (uint64_t)stride_bytes * (height - 1) + row_bytes;
  if (!readable(vmm, guest_va, span)) {
    return ERR(RESULT_MEMORY_FAULT, "framebuffer: source surface is not mapped readable");
  }

  uint32_t *publish_word = word(base, FRAMEBUFFER_PUBLISH_OFFSET);
  const uint32_t publish = __atomic_load_n(publish_word, __ATOMIC_RELAXED);
  const uint32_t slot = publish % FRAMEBUFFER_SLOT_COUNT;
  uint8_t *pixels = base + slot_offset(slot);
  for (uint32_t row = 0; row < height; row++) {
    const Error copied = vmm_read_block(vmm, guest_va + (uint64_t)row * stride_bytes,
                                        pixels + (uint64_t)row * row_bytes, row_bytes);
    if (!error_is_ok(copied)) return copied; /* unreachable: checked above */
  }
  uint8_t *meta = base + FRAMEBUFFER_META_OFFSET + slot * FRAMEBUFFER_META_BYTES;
  put_u32(meta + FRAMEBUFFER_META_WIDTH_OFFSET, width);
  put_u32(meta + FRAMEBUFFER_META_HEIGHT_OFFSET, height);
  put_u32(meta + FRAMEBUFFER_META_STRIDE_OFFSET, row_bytes);
  put_u32(meta + FRAMEBUFFER_META_FORMAT_OFFSET, (uint32_t)format);
  __atomic_store_n(publish_word, publish + 1, __ATOMIC_RELEASE);
  notify_publish(publish_word);
  return OK;
}

uint32_t framebuffer_publish_count(void) {
  uint8_t *base = region();
  return base ? __atomic_load_n(word(base, FRAMEBUFFER_PUBLISH_OFFSET), __ATOMIC_ACQUIRE) : 0;
}

uint32_t framebuffer_consume_count(void) {
  uint8_t *base = region();
  return base ? __atomic_load_n(word(base, FRAMEBUFFER_CONSUME_OFFSET), __ATOMIC_ACQUIRE) : 0;
}

Framebuffer_Slot_Info framebuffer_slot_info(uint32_t slot) {
  Framebuffer_Slot_Info info = {0};
  uint8_t *base = region();
  if (!base || slot >= FRAMEBUFFER_SLOT_COUNT) return info;
  const uint8_t *meta = base + FRAMEBUFFER_META_OFFSET + slot * FRAMEBUFFER_META_BYTES;
  info.width = get_u32(meta + FRAMEBUFFER_META_WIDTH_OFFSET);
  info.height = get_u32(meta + FRAMEBUFFER_META_HEIGHT_OFFSET);
  info.stride_bytes = get_u32(meta + FRAMEBUFFER_META_STRIDE_OFFSET);
  info.format = get_u32(meta + FRAMEBUFFER_META_FORMAT_OFFSET);
  return info;
}

const uint8_t *framebuffer_slot_pixels(uint32_t slot) {
  uint8_t *base = region();
  if (!base || slot >= FRAMEBUFFER_SLOT_COUNT) return NULL;
  return base + slot_offset(slot);
}

void framebuffer_store_consume(uint32_t presented_publish_value) {
  uint8_t *base = region();
  if (!base) return;
  __atomic_store_n(word(base, FRAMEBUFFER_CONSUME_OFFSET), presented_publish_value,
                   __ATOMIC_RELEASE);
}

void framebuffer_reset(void) {
  uint8_t *base = region();
  if (base) memset(base, 0, LAYOUT_FRAMEBUFFER_HEADER_BYTES);
}
