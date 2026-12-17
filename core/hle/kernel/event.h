/**
 * Kernel events (DESIGN.md §12; v3.50, Thread-2). One event has two
 * handles: the writable half signals it (SignalEvent), the readable half
 * is what a thread waits on (WaitSynchronization) and resets
 * (ResetSignal); either clears it (ClearEvent). An event stays signaled
 * until it is cleared, waking every waiter.
 *
 * Storage: a fixed pool of EVENT_POOL_CAPACITY slots per process
 * (HLE_Context::events), named from the handle table by slot. A slot is
 * OPEN while either half has a handle, CLOSED once both have gone, and
 * FREE again only when the SVC layer has checked that no thread still
 * waits on it (svc_sync.c), so a waiter's pointer never aliases a new
 * event in a reused slot.
 */
#ifndef SWITCH_HLE_KERNEL_EVENT_H
#define SWITCH_HLE_KERNEL_EVENT_H

#include <stdbool.h>
#include <stdint.h>

#include "hle/kernel/wait_object.h"

#define EVENT_POOL_CAPACITY 256u
#define EVENT_NO_SLOT ((uint32_t)0xFFFFFFFF)

typedef enum Event_Slot_State {
  EVENT_SLOT_FREE = 0,
  EVENT_SLOT_OPEN,   /* at least one half is referenced */
  EVENT_SLOT_CLOSED, /* both halves unreferenced; not yet free (see above) */
} Event_Slot_State;

typedef struct Kernel_Event {
  Event_Slot_State state;
  /* References to each half: one per guest handle, plus one per host
   * owner (a service that keeps an event and hands out its readable half
   * as copy handles, ipc.h). v3.52: counts, so one half can have several
   * handles. */
  uint32_t readable_refs;
  uint32_t writable_refs;
  Wait_Object signal;
} Kernel_Event;

typedef struct Event_Pool {
  Kernel_Event slots[EVENT_POOL_CAPACITY];
} Event_Pool;

/* Every slot FREE. */
void event_pool_init(Event_Pool *pool);

/* The lowest FREE slot, now OPEN with one reference to each half and
 * unsignaled; EVENT_NO_SLOT if none is FREE. */
uint32_t event_pool_create(Event_Pool *pool);

/* The event in `slot` if it is OPEN; NULL otherwise. */
Kernel_Event *event_pool_get(Event_Pool *pool, uint32_t slot);

/* One more reference to a half (a new handle to it). False if the slot is
 * not OPEN or that half has no reference left to share. */
bool event_pool_ref_half(Event_Pool *pool, uint32_t slot, bool readable);

/* Drops one reference to a half. Once both halves have none, the slot is
 * CLOSED. False if the slot is not OPEN or that half has no reference. */
bool event_pool_release_half(Event_Pool *pool, uint32_t slot, bool readable);

/* A CLOSED slot whose signal no thread waits on becomes FREE. False if
 * the slot is not CLOSED. */
bool event_pool_free_closed(Event_Pool *pool, uint32_t slot);

#endif /* SWITCH_HLE_KERNEL_EVENT_H */
