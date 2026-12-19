/**
 * Unit tests for bindings/framebuffer.ts, the mirror of
 * core/gpu/framebuffer.h (§6). The constants are checked against the C
 * headers themselves, so the two sides cannot drift silently.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import {
  FRAMEBUFFER_CONSUME_WORD,
  FRAMEBUFFER_HEADER_BYTES,
  FRAMEBUFFER_MAX_HEIGHT,
  FRAMEBUFFER_MAX_WIDTH,
  FRAMEBUFFER_META_BYTES,
  FRAMEBUFFER_META_OFFSET,
  FRAMEBUFFER_PUBLISH_WORD,
  FRAMEBUFFER_SLOT_BYTES,
  FramebufferFormat,
  framebufferCounters,
  framebufferSlotOffset,
  framebufferSlotPixels,
  newestFrame,
  readFramebufferSlotInfo,
} from "../../bindings/framebuffer.ts";
import type { MemoryLayout } from "../../bindings/layout.ts";

const REPO_ROOT = new URL("../../../../", import.meta.url);

function define(path: string, name: string): number {
  const text = readFileSync(new URL(path, REPO_ROOT), "utf8");
  const match = new RegExp(`#define ${name} \\(?(?:\\(uint64_t\\))?(\\d+)u?\\)?`).exec(text);
  assert.ok(match, `no numeric #define ${name} in ${path}`);
  return Number(match[1]);
}

const BASE = 64;

function fixture(): { memory: WebAssembly.Memory; layout: MemoryLayout } {
  const pages = Math.ceil((BASE + FRAMEBUFFER_HEADER_BYTES + 2 * FRAMEBUFFER_SLOT_BYTES) / 65_536);
  const memory = new WebAssembly.Memory({ initial: pages, maximum: pages });
  const layout = { framebufferSlotBase: BASE } as unknown as MemoryLayout;
  return { memory, layout };
}

test("constants match core/gpu/framebuffer.h and core/common/layout.h", () => {
  const fb = "core/gpu/framebuffer.h";
  const lay = "core/common/layout.h";
  assert.equal(FRAMEBUFFER_PUBLISH_WORD * 4, define(fb, "FRAMEBUFFER_PUBLISH_OFFSET"));
  assert.equal(FRAMEBUFFER_CONSUME_WORD * 4, define(fb, "FRAMEBUFFER_CONSUME_OFFSET"));
  assert.equal(FRAMEBUFFER_META_OFFSET, define(fb, "FRAMEBUFFER_META_OFFSET"));
  assert.equal(FRAMEBUFFER_META_BYTES, define(fb, "FRAMEBUFFER_META_BYTES"));
  assert.equal(FRAMEBUFFER_HEADER_BYTES, define(lay, "LAYOUT_FRAMEBUFFER_HEADER_BYTES"));
  assert.equal(FRAMEBUFFER_MAX_WIDTH, define(lay, "LAYOUT_FRAMEBUFFER_MAX_WIDTH"));
  assert.equal(FRAMEBUFFER_MAX_HEIGHT, define(lay, "LAYOUT_FRAMEBUFFER_MAX_HEIGHT"));
  assert.equal(FRAMEBUFFER_SLOT_BYTES, FRAMEBUFFER_MAX_WIDTH * FRAMEBUFFER_MAX_HEIGHT *
    define(lay, "LAYOUT_FRAMEBUFFER_BYTES_PER_PIXEL"));
  const text = readFileSync(new URL("core/gpu/framebuffer.h", REPO_ROOT), "utf8");
  assert.match(text, /FRAMEBUFFER_FORMAT_NONE = 0,/);
  assert.match(text, /FRAMEBUFFER_FORMAT_RGBA8888 = 1,/);
  assert.equal(FramebufferFormat.Rgba8888, 1);
});

test("slot offsets follow the header; out-of-range slots throw", () => {
  assert.equal(framebufferSlotOffset(0), FRAMEBUFFER_HEADER_BYTES);
  assert.equal(framebufferSlotOffset(1), FRAMEBUFFER_HEADER_BYTES + FRAMEBUFFER_SLOT_BYTES);
  assert.throws(() => framebufferSlotOffset(2), RangeError);
  assert.throws(() => framebufferSlotOffset(-1), RangeError);
  assert.throws(() => framebufferSlotOffset(0.5), RangeError);
});

test("metadata and pixels are read where the core writes them", () => {
  const { memory, layout } = fixture();
  const view = new DataView(memory.buffer);
  const meta = BASE + FRAMEBUFFER_META_OFFSET + FRAMEBUFFER_META_BYTES; // slot 1
  view.setUint32(meta, 3, true);
  view.setUint32(meta + 4, 2, true);
  view.setUint32(meta + 8, 12, true);
  view.setUint32(meta + 12, FramebufferFormat.Rgba8888, true);
  const info = readFramebufferSlotInfo(memory, layout, 1);
  assert.deepEqual(info, { width: 3, height: 2, strideBytes: 12, format: 1 });
  const pixelsAt = BASE + FRAMEBUFFER_HEADER_BYTES + FRAMEBUFFER_SLOT_BYTES;
  new Uint8Array(memory.buffer, pixelsAt, 24).set(Array.from({ length: 24 }, (_, i) => i + 1));
  const pixels = framebufferSlotPixels(memory, layout, 1, info);
  assert.equal(pixels.length, 24);
  assert.equal(pixels[0], 1);
  assert.equal(pixels[23], 24);
  assert.throws(() => framebufferSlotPixels(memory, layout, 1,
    { width: 1, height: FRAMEBUFFER_MAX_HEIGHT + 1, strideBytes: FRAMEBUFFER_MAX_WIDTH * 4, format: 1 }), RangeError);
});

test("counters are the first two int32 words at the region base", () => {
  const { memory, layout } = fixture();
  const counters = framebufferCounters(memory, layout);
  Atomics.store(counters, FRAMEBUFFER_PUBLISH_WORD, 7);
  Atomics.store(counters, FRAMEBUFFER_CONSUME_WORD, 5);
  const view = new DataView(memory.buffer);
  assert.equal(view.getUint32(BASE, true), 7);
  assert.equal(view.getUint32(BASE + 4, true), 5);
});

test("newestFrame applies the §6 rule, including across wrap", () => {
  assert.equal(newestFrame(0, 0), null);
  assert.deepEqual(newestFrame(1, 0), { publish: 1, slot: 0 });
  assert.deepEqual(newestFrame(2, 0), { publish: 2, slot: 1 });
  assert.deepEqual(newestFrame(4, 2), { publish: 4, slot: 1 }); // frame 3 skipped
  assert.equal(newestFrame(4, 4), null);
  assert.deepEqual(newestFrame(0, -1), { publish: 0, slot: 1 }); // 2^32 - 1 -> 0
  assert.equal(newestFrame(-1, 0xFFFF_FFFF), null); // int32 view of the same value
  assert.equal(newestFrame(0xFFFF_FFFF, -1), null); // consume read through the Int32Array
});
