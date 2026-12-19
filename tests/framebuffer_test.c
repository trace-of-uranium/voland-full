/* Framebuffer slots (core/gpu/framebuffer.h; docs/DESIGN.md section 6). */
#include "common/layout.h"
#include "common/vmm.h"
#include "gpu/framebuffer.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                                \
  do {                                                                             \
    if (!(cond)) {                                                                 \
      fprintf(stderr, "[framebuffer_test] FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      exit(1);                                                                     \
    }                                                                              \
  } while (0)
#define CHECK_OK(expr) CHECK((expr).code == RESULT_OK)
#define CHECK_CODE(expr, expected) CHECK((expr).code == (expected))

/* Two readable pages, then an unmapped one, then a readable page
 * followed by a write-only one. */
#define SRC_GVA ((uint64_t)0x10000000)
#define SRC_PA ((uint64_t)0x200000)
#define SRC_BYTES ((uint64_t)2 * VMM_PAGE_SIZE)
#define HOLE_GVA (SRC_GVA + SRC_BYTES)
#define BEFORE_NOREAD_GVA (HOLE_GVA + VMM_PAGE_SIZE)
#define BEFORE_NOREAD_PA (SRC_PA + SRC_BYTES)
#define NOREAD_GVA (BEFORE_NOREAD_GVA + VMM_PAGE_SIZE)
#define NOREAD_PA (BEFORE_NOREAD_PA + VMM_PAGE_SIZE)

#define W 8u
#define H 5u
#define STRIDE 48u /* 32 bytes of pixels + 16 of padding per row */

static VMM_Context *g_vmm;

/* The pixel byte the source holds at (x, y, channel), frame `tag`. */
static uint8_t pattern(uint32_t tag, uint32_t x, uint32_t y, uint32_t c) {
  return (uint8_t)(tag * 37u + y * 11u + x * 4u + c);
}

/* Fills the source with frame `tag`'s pixels and 0xEE in the padding. */
static void fill_source(uint32_t tag) {
  static uint8_t buf[STRIDE * H];
  memset(buf, 0xEE, sizeof buf);
  for (uint32_t y = 0; y < H; y++)
    for (uint32_t x = 0; x < W; x++)
      for (uint32_t c = 0; c < 4; c++) buf[y * STRIDE + x * 4 + c] = pattern(tag, x, y, c);
  CHECK_OK(vmm_write_block(g_vmm, SRC_GVA, buf, sizeof buf));
}

static void expect_slot(uint32_t slot, uint32_t tag) {
  const Framebuffer_Slot_Info info = framebuffer_slot_info(slot);
  CHECK(info.width == W && info.height == H);
  CHECK(info.stride_bytes == W * 4);
  CHECK(info.format == FRAMEBUFFER_FORMAT_RGBA8888);
  const uint8_t *px = framebuffer_slot_pixels(slot);
  for (uint32_t y = 0; y < H; y++)
    for (uint32_t x = 0; x < W; x++)
      for (uint32_t c = 0; c < 4; c++) CHECK(px[(y * W + x) * 4 + c] == pattern(tag, x, y, c));
}

static Error publish(void) {
  return framebuffer_publish_from_guest(g_vmm, SRC_GVA, W, H, STRIDE, FRAMEBUFFER_FORMAT_RGBA8888);
}

/* The wire layout matches §6 and the slots sit where the header says. */
static void test_layout(void) {
  const uint8_t *base = (const uint8_t *)(uintptr_t)layout_get()->framebuffer_slot_base;
  CHECK(framebuffer_slot_pixels(0) == base + LAYOUT_FRAMEBUFFER_HEADER_BYTES);
  CHECK(framebuffer_slot_pixels(1) == base + LAYOUT_FRAMEBUFFER_HEADER_BYTES +
                                          LAYOUT_FRAMEBUFFER_SLOT_BYTES);
  CHECK(framebuffer_slot_pixels(2) == NULL);
  CHECK(FRAMEBUFFER_PUBLISH_OFFSET == 0 && FRAMEBUFFER_CONSUME_OFFSET == 4);
  CHECK(FRAMEBUFFER_META_OFFSET == 8 && FRAMEBUFFER_META_BYTES == 16);
  CHECK(framebuffer_publish_count() == 0 && framebuffer_consume_count() == 0);
  CHECK(framebuffer_slot_info(0).format == FRAMEBUFFER_FORMAT_NONE);
  CHECK(framebuffer_slot_info(5).width == 0);
}

/* Frames alternate slots; the publish word is read straight off the
 * wire, the way the GPU worker reads it. */
static void test_alternation_and_backpressure(void) {
  framebuffer_reset();
  const uint8_t *base = (const uint8_t *)(uintptr_t)layout_get()->framebuffer_slot_base;
  fill_source(1);
  CHECK(framebuffer_slot_free());
  CHECK_OK(publish());
  CHECK(base[0] == 1 && base[1] == 0 && framebuffer_publish_count() == 1);
  expect_slot(0, 1);
  CHECK(framebuffer_slot_info(1).format == FRAMEBUFFER_FORMAT_NONE);

  fill_source(2);
  CHECK_OK(publish());
  CHECK(framebuffer_publish_count() == 2);
  expect_slot(1, 2);
  expect_slot(0, 1);

  /* Two outstanding: the third frame waits and nothing changes. */
  CHECK(!framebuffer_slot_free());
  fill_source(3);
  CHECK_CODE(publish(), RESULT_WOULD_BLOCK);
  CHECK(framebuffer_publish_count() == 2);
  expect_slot(0, 1);
  expect_slot(1, 2);

  /* The GPU presents frame 1 (publish value 1): one slot frees. */
  framebuffer_store_consume(1);
  CHECK(framebuffer_slot_free());
  CHECK_OK(publish());
  CHECK(framebuffer_publish_count() == 3);
  expect_slot(0, 3);
  expect_slot(1, 2);
  CHECK(!framebuffer_slot_free());
}

/* §6, v3.29: the consumer stores the publish value it read. After a
 * skipped frame (it read 4 and presented slot 1, skipping frame 3) both
 * slots are free; an increment would have left one counted as busy. */
static void test_consume_is_a_store(void) {
  framebuffer_reset();
  for (uint32_t i = 0; i < 2; i++) {
    fill_source(10 + i);
    CHECK_OK(publish());
  }
  framebuffer_store_consume(2);
  for (uint32_t i = 2; i < 4; i++) {
    fill_source(10 + i);
    CHECK_OK(publish());
  }
  CHECK(framebuffer_publish_count() == 4);
  framebuffer_store_consume(4);
  CHECK(framebuffer_consume_count() == 4);
  fill_source(20);
  CHECK_OK(publish());
  fill_source(21);
  CHECK_OK(publish());
  expect_slot(0, 20);
  expect_slot(1, 21);
  CHECK_CODE(publish(), RESULT_WOULD_BLOCK);
}

/* The counters wrap: frames 0xFFFFFFFF and 0 go to slots 1 and 0. */
static void test_counter_wrap(void) {
  framebuffer_reset();
  uint32_t *words = (uint32_t *)(uintptr_t)layout_get()->framebuffer_slot_base;
  words[0] = UINT32_MAX;
  words[1] = UINT32_MAX;
  fill_source(30);
  CHECK_OK(publish());
  CHECK(framebuffer_publish_count() == 0);
  expect_slot(1, 30);
  fill_source(31);
  CHECK_OK(publish());
  expect_slot(0, 31);
  CHECK_CODE(publish(), RESULT_WOULD_BLOCK);
}

static void expect_rejected(uint64_t gva, uint32_t w, uint32_t h, uint32_t stride,
                            Framebuffer_Format format, Result code) {
  const uint8_t *base = (const uint8_t *)(uintptr_t)layout_get()->framebuffer_slot_base;
  static uint8_t before[LAYOUT_FRAMEBUFFER_HEADER_BYTES];
  static uint8_t slots[FRAMEBUFFER_SLOT_COUNT][W * H * 4];
  memcpy(before, base, sizeof before);
  for (uint32_t s = 0; s < FRAMEBUFFER_SLOT_COUNT; s++)
    memcpy(slots[s], framebuffer_slot_pixels(s), sizeof slots[s]);
  CHECK_CODE(framebuffer_publish_from_guest(g_vmm, gva, w, h, stride, format), code);
  CHECK(memcmp(before, base, sizeof before) == 0);
  for (uint32_t s = 0; s < FRAMEBUFFER_SLOT_COUNT; s++)
    CHECK(memcmp(slots[s], framebuffer_slot_pixels(s), sizeof slots[s]) == 0);
}

static void test_rejections(void) {
  framebuffer_reset();
  /* Slot 0 holds frame 40; each failure below must leave both slots,
   * the counters and the metadata as they were. */
  fill_source(40);
  CHECK_OK(publish());
  framebuffer_reset();
  fill_source(41);
  const Result bad_arg = RESULT_INVALID_ARGUMENT;
  expect_rejected(SRC_GVA, 0, H, STRIDE, FRAMEBUFFER_FORMAT_RGBA8888, bad_arg);
  expect_rejected(SRC_GVA, W, 0, STRIDE, FRAMEBUFFER_FORMAT_RGBA8888, bad_arg);
  expect_rejected(SRC_GVA, FRAMEBUFFER_MAX_WIDTH + 1, 1, (FRAMEBUFFER_MAX_WIDTH + 1) * 4,
                  FRAMEBUFFER_FORMAT_RGBA8888, bad_arg);
  expect_rejected(SRC_GVA, 1, FRAMEBUFFER_MAX_HEIGHT + 1, 4, FRAMEBUFFER_FORMAT_RGBA8888, bad_arg);
  expect_rejected(SRC_GVA, W, H, W * 4 - 1, FRAMEBUFFER_FORMAT_RGBA8888, bad_arg);
  expect_rejected(SRC_GVA, W, H, STRIDE, FRAMEBUFFER_FORMAT_NONE, bad_arg);
  expect_rejected(SRC_GVA, W, H, STRIDE, (Framebuffer_Format)2, bad_arg);
  CHECK_CODE(framebuffer_publish_from_guest(NULL, SRC_GVA, W, H, STRIDE,
                                            FRAMEBUFFER_FORMAT_RGBA8888),
             bad_arg);

  /* The surface's last row runs one byte into the unmapped page. */
  const uint64_t crossing = HOLE_GVA - ((uint64_t)STRIDE * (H - 1) + W * 4) + 1;
  expect_rejected(crossing, W, H, STRIDE, FRAMEBUFFER_FORMAT_RGBA8888, RESULT_MEMORY_FAULT);
  /* Ending exactly at the hole is fine. */
  CHECK_OK(framebuffer_publish_from_guest(g_vmm, crossing - 1, W, H, STRIDE,
                                          FRAMEBUFFER_FORMAT_RGBA8888));
  /* A mapped page without read permission faults too, also when only
   * the last row reaches it (the rows before it are readable). */
  expect_rejected(NOREAD_GVA, W, H, STRIDE, FRAMEBUFFER_FORMAT_RGBA8888, RESULT_MEMORY_FAULT);
  {
    static uint8_t ones[VMM_PAGE_SIZE];
    memset(ones, 0x5A, sizeof ones); /* unlike anything already in a slot */
    CHECK_OK(vmm_write_block(g_vmm, BEFORE_NOREAD_GVA, ones, sizeof ones));
  }
  expect_rejected(NOREAD_GVA - ((uint64_t)STRIDE * (H - 1) + W * 4) + 1, W, H, STRIDE,
                  FRAMEBUFFER_FORMAT_RGBA8888, RESULT_MEMORY_FAULT);
  /* Exactly the maximum size passes the size checks (and then faults:
   * the test maps far less than a full frame). */
  expect_rejected(SRC_GVA, FRAMEBUFFER_MAX_WIDTH, FRAMEBUFFER_MAX_HEIGHT,
                  FRAMEBUFFER_MAX_WIDTH * 4, FRAMEBUFFER_FORMAT_RGBA8888, RESULT_MEMORY_FAULT);
}

/* No layout: nothing to publish into. */
static void test_no_layout(void) {
  CHECK(!framebuffer_slot_free());
  CHECK(framebuffer_publish_count() == 0);
  CHECK(framebuffer_slot_pixels(0) == NULL);
  CHECK_CODE(framebuffer_publish_from_guest(NULL, SRC_GVA, W, H, STRIDE,
                                            FRAMEBUFFER_FORMAT_RGBA8888),
             RESULT_INVALID_ARGUMENT);
}

int main(void) {
  test_no_layout();
  CHECK_OK(layout_create());
  g_vmm = vmm_create();
  CHECK(g_vmm != NULL);
  CHECK_OK(layout_guest_ram_commit(SRC_PA, SRC_BYTES + 2 * VMM_PAGE_SIZE));
  CHECK_OK(vmm_map(g_vmm, BEFORE_NOREAD_GVA, BEFORE_NOREAD_PA, VMM_PAGE_SIZE,
                   VMM_PERM_R | VMM_PERM_W));
  CHECK_OK(vmm_map(g_vmm, SRC_GVA, SRC_PA, SRC_BYTES, VMM_PERM_R | VMM_PERM_W));
  CHECK_OK(vmm_map(g_vmm, NOREAD_GVA, NOREAD_PA, VMM_PAGE_SIZE, VMM_PERM_W));
  test_layout();
  test_alternation_and_backpressure();
  test_consume_is_a_store();
  test_counter_wrap();
  test_rejections();
  vmm_destroy(g_vmm);
  layout_destroy();
  puts("[framebuffer_test] all tests passed");
  return 0;
}
