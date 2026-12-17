/**
 * core/hle/kernel/event unit test (v3.50): slots, halves, the
 * OPEN -> CLOSED -> FREE life of a slot, shared halves (v3.52), a full
 * pool.
 */
#define CHECK_NAME "event_test"
#include "check.h"

#include "hle/kernel/event.h"

#include <string.h>

static Event_Pool g_pool;

int main(void) {
  Event_Pool *pool = &g_pool;
  memset(pool, 0xAB, sizeof(*pool));
  event_pool_init(pool);
  CHECK(event_pool_get(pool, 0) == NULL);

  /* Lowest free slot, both halves open, unsignaled. */
  const uint32_t a = event_pool_create(pool);
  const uint32_t b = event_pool_create(pool);
  CHECK(a == 0 && b == 1);
  Kernel_Event *event = event_pool_get(pool, a);
  CHECK(event && event->readable_refs == 1 && event->writable_refs == 1 && !event->signal.signaled);
  CHECK(event_pool_get(pool, EVENT_POOL_CAPACITY) == NULL);

  /* Halves: each closes once; the slot is CLOSED once both have. */
  CHECK(!event_pool_free_closed(pool, a)); /* not CLOSED */
  CHECK(event_pool_release_half(pool, a, false));
  CHECK(!event_pool_release_half(pool, a, false));
  CHECK(event_pool_get(pool, a) != NULL);
  CHECK(event_pool_release_half(pool, a, true));
  CHECK(pool->slots[a].state == EVENT_SLOT_CLOSED && event_pool_get(pool, a) == NULL);
  CHECK(!event_pool_release_half(pool, a, true));

  /* v3.52: a half can have several handles. The slot stays OPEN until
   * every reference to both halves is gone; a released half cannot be
   * shared again. */
  event = event_pool_get(pool, b);
  CHECK(event_pool_ref_half(pool, b, true) && event_pool_ref_half(pool, b, true));
  CHECK(event->readable_refs == 3 && event->writable_refs == 1);
  CHECK(event_pool_release_half(pool, b, false));
  CHECK(!event_pool_ref_half(pool, b, false));
  CHECK(event_pool_release_half(pool, b, true) && event_pool_release_half(pool, b, true));
  CHECK(event_pool_get(pool, b) != NULL && event->readable_refs == 1);
  CHECK(event_pool_release_half(pool, b, true));
  CHECK(pool->slots[b].state == EVENT_SLOT_CLOSED);
  CHECK(!event_pool_ref_half(pool, b, true));
  CHECK(!event_pool_ref_half(NULL, 0, true) && !event_pool_ref_half(pool, EVENT_POOL_CAPACITY, true));
  CHECK(event_pool_free_closed(pool, b));
  CHECK(event_pool_create(pool) == b);

  /* CLOSED is not FREE: create skips it until it is freed. */
  CHECK(event_pool_create(pool) == 2);
  event_pool_get(pool, 2)->signal.signaled = true;
  CHECK(event_pool_free_closed(pool, a));
  CHECK(pool->slots[a].state == EVENT_SLOT_FREE);
  CHECK(event_pool_create(pool) == a);
  CHECK(!event_pool_get(pool, a)->signal.signaled);

  /* A full pool. */
  for (uint32_t i = 3; i < EVENT_POOL_CAPACITY; i++) CHECK(event_pool_create(pool) == i);
  CHECK(event_pool_create(pool) == EVENT_NO_SLOT);
  CHECK(event_pool_create(NULL) == EVENT_NO_SLOT);
  CHECK(!event_pool_release_half(NULL, 0, true));
  CHECK(!event_pool_free_closed(pool, EVENT_POOL_CAPACITY));

  /* A reused slot starts clean. */
  CHECK(event_pool_release_half(pool, 2, true) && event_pool_release_half(pool, 2, false));
  CHECK(event_pool_free_closed(pool, 2));
  CHECK(event_pool_create(pool) == 2 && !event_pool_get(pool, 2)->signal.signaled);

  printf("[" CHECK_NAME "] ok\n");
  return 0;
}
