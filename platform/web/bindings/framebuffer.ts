/**
 * Framebuffer slots (§6, "Frame handoff"): the JS-side mirror of
 * core/gpu/framebuffer.h. The CPU worker's core publishes frames here;
 * the GPU worker presents them (P3-2). Offsets are relative to the
 * layout's framebufferSlotBase; nothing here hardcodes an address.
 *
 * Header words (uint32, little-endian, used with Atomics):
 *   word 0  publish counter: frames published by the core
 *   word 1  consume counter: the publish value last presented (a store
 *           of what was read, never an increment, §6 v3.29)
 * then per-slot metadata from byte 8, 16 bytes each:
 *   width, height, stride in bytes, format.
 */
import type { MemoryLayout } from "./layout.ts";

export const FRAMEBUFFER_SLOT_COUNT = 2;
export const FRAMEBUFFER_HEADER_BYTES = 128;
export const FRAMEBUFFER_MAX_WIDTH = 1920;
export const FRAMEBUFFER_MAX_HEIGHT = 1080;
export const FRAMEBUFFER_SLOT_BYTES = FRAMEBUFFER_MAX_WIDTH * FRAMEBUFFER_MAX_HEIGHT * 4;
export const FRAMEBUFFER_PUBLISH_WORD = 0;
export const FRAMEBUFFER_CONSUME_WORD = 1;
export const FRAMEBUFFER_META_OFFSET = 8;
export const FRAMEBUFFER_META_BYTES = 16;

/* Metadata format values, core/gpu/framebuffer.h Framebuffer_Format. */
export const FramebufferFormat = {
  None: 0,
  Rgba8888: 1,
} as const;
export type FramebufferFormat = (typeof FramebufferFormat)[keyof typeof FramebufferFormat];

export interface FramebufferSlotInfo {
  readonly width: number;
  readonly height: number;
  readonly strideBytes: number;
  readonly format: number; /* FramebufferFormat */
}

/** The header's counters as int32 words, for Atomics.load / store / waitAsync. */
export function framebufferCounters(memory: WebAssembly.Memory, layout: MemoryLayout): Int32Array {
  return new Int32Array(memory.buffer, layout.framebufferSlotBase, 2);
}

export function framebufferSlotOffset(slot: number): number {
  if (!Number.isInteger(slot) || slot < 0 || slot >= FRAMEBUFFER_SLOT_COUNT) {
    throw new RangeError(`framebuffer slot ${slot} out of range`);
  }
  return FRAMEBUFFER_HEADER_BYTES + slot * FRAMEBUFFER_SLOT_BYTES;
}

/** Decodes one slot's metadata. Read it after an Atomics.load of the publish word. */
export function readFramebufferSlotInfo(
  memory: WebAssembly.Memory, layout: MemoryLayout, slot: number,
): FramebufferSlotInfo {
  framebufferSlotOffset(slot); // validates `slot`
  const view = new DataView(
    memory.buffer, layout.framebufferSlotBase + FRAMEBUFFER_META_OFFSET + slot * FRAMEBUFFER_META_BYTES,
    FRAMEBUFFER_META_BYTES,
  );
  return {
    width: view.getUint32(0, true),
    height: view.getUint32(4, true),
    strideBytes: view.getUint32(8, true),
    format: view.getUint32(12, true),
  };
}

/** A view (no copy) of a slot's packed pixels: strideBytes * height bytes. */
export function framebufferSlotPixels(
  memory: WebAssembly.Memory, layout: MemoryLayout, slot: number, info: FramebufferSlotInfo,
): Uint8Array {
  const bytes = info.strideBytes * info.height;
  if (bytes > FRAMEBUFFER_SLOT_BYTES) throw new RangeError("framebuffer slot metadata is corrupt");
  return new Uint8Array(memory.buffer, layout.framebufferSlotBase + framebufferSlotOffset(slot), bytes);
}

/**
 * §6 consumer rule: for publish value P > consume, the newest frame is in
 * slot (P - 1) % 2. Returns null when nothing new is published. The
 * caller presents it, then stores P into the consume word.
 */
export function newestFrame(publish: number, consume: number): { readonly publish: number; readonly slot: number } | null {
  const p = publish >>> 0;
  if (p === consume >>> 0) return null;
  return { publish: p, slot: (p + FRAMEBUFFER_SLOT_COUNT - 1) % FRAMEBUFFER_SLOT_COUNT };
}
