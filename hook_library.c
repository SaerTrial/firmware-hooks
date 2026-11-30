/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Built into every hook library, once. FIRMWARE_HOOK constructors run while
 * the engine loads the library, before the library has the engine's calls,
 * so hook_register() only queues each hook. firmware_hooks_init() then hands
 * the queue to the engine.
 */
#include <stdlib.h>
#include "hook_api.h"

const HookLibraryApi *hook_engine;

static struct Queued {
    const char *name;
    hook_fn fn;
    struct Queued *next;
} *queue;

void hook_register(const char *name, hook_fn fn)
{
    struct Queued *q = malloc(sizeof(*q));

    if (!q) {
        abort();
    }
    *q = (struct Queued){ .name = name, .fn = fn, .next = queue };
    queue = q;
}

int firmware_hooks_init(const HookLibraryApi *api)
{
    if (api->version != HOOK_LIBRARY_VERSION || api->size < sizeof(*api)) {
        return -1;
    }
    hook_engine = api;
    while (queue) {
        struct Queued *q = queue;

        queue = q->next;
        api->register_hook(q->name, q->fn);
        free(q);
    }
    return 0;
}
