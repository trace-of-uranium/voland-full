/**
 * Kernel event storage. See event.h.
 */
#include "hle/kernel/event.h"

#include <string.h>

void event_pool_init(Event_Pool *pool) {
  if (pool) memset(pool, 0, sizeof(*pool));
}

uint32_t event_pool_create(Event_Pool *pool) {
  if (!pool) return EVENT_NO_SLOT;
  for (uint32_t slot = 0; slot < EVENT_POOL_CAPACITY; slot++) {
    Kernel_Event *event = &pool->slots[slot];
    if (event->state != EVENT_SLOT_FREE) continue;
    memset(event, 0, sizeof(*event));
    event->state = EVENT_SLOT_OPEN;
    event->readable_refs = 1;
    event->writable_refs = 1;
    return slot;
  }
  return EVENT_NO_SLOT;
}

Kernel_Event *event_pool_get(Event_Pool *pool, uint32_t slot) {
  if (!pool || slot >= EVENT_POOL_CAPACITY) return NULL;
  Kernel_Event *event = &pool->slots[slot];
  return event->state == EVENT_SLOT_OPEN ? event : NULL;
}

bool event_pool_ref_half(Event_Pool *pool, uint32_t slot, bool readable) {
  Kernel_Event *event = event_pool_get(pool, slot);
  if (!event) return false;
  uint32_t *refs = readable ? &event->readable_refs : &event->writable_refs;
  if (*refs == 0 || *refs == UINT32_MAX) return false;
  (*refs)++;
  return true;
}

bool event_pool_release_half(Event_Pool *pool, uint32_t slot, bool readable) {
  Kernel_Event *event = event_pool_get(pool, slot);
  if (!event) return false;
  uint32_t *refs = readable ? &event->readable_refs : &event->writable_refs;
  if (*refs == 0) return false;
  (*refs)--;
  if (event->readable_refs == 0 && event->writable_refs == 0) event->state = EVENT_SLOT_CLOSED;
  return true;
}

bool event_pool_free_closed(Event_Pool *pool, uint32_t slot) {
  if (!pool || slot >= EVENT_POOL_CAPACITY) return false;
  Kernel_Event *event = &pool->slots[slot];
  if (event->state != EVENT_SLOT_CLOSED) return false;
  memset(event, 0, sizeof(*event));
  return true;
}
