/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * The contract between an engine and a hook library: the table of engine
 * calls that the engine hands the library, and the library's entry point.
 * Hooks do not use this file directly; they use hook_api.h.
 *
 * It includes no QEMU header, so a hook library builds without a QEMU tree.
 * CPUState stays opaque, and vaddr is the same type as in QEMU.
 */
#ifndef FIRMWARE_HOOKS_HOOK_LIBRARY_H
#define FIRMWARE_HOOKS_HOOK_LIBRARY_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

typedef struct CPUState CPUState;   /* the engine's CPU; a hook only passes it on */
typedef uint64_t vaddr;             /* a guest address */
typedef void (*hook_fn)(CPUState *cs);

/*
 * Raise this when a call in the table changes. A call added at the end does
 * not need it: `size` tells a library which calls the engine has.
 */
#define HOOK_LIBRARY_VERSION 1

/* The engine's calls. hook_api.h says what each one does. */
typedef struct HookLibraryApi {
    uint32_t version;               /* HOOK_LIBRARY_VERSION of the engine */
    uint32_t size;                  /* sizeof(HookLibraryApi) in the engine */
    void (*register_hook)(const char *name, hook_fn fn);
    uint64_t (*arg)(CPUState *cs, unsigned n);
    void (*set_ret)(CPUState *cs, uint64_t val);
    uint64_t (*read_reg)(CPUState *cs, unsigned reg);
    void (*write_reg)(CPUState *cs, unsigned reg, uint64_t val);
    int (*reg_index)(const char *name);
    void (*read_mem)(CPUState *cs, vaddr addr, void *buf, size_t len);
    void (*write_mem)(CPUState *cs, vaddr addr, const void *buf, size_t len);
    void (*input_to_guest)(CPUState *cs, vaddr addr, size_t len);
    void (*vlog)(const char *fmt, va_list ap) __attribute__((format(printf, 1, 0)));
} HookLibraryApi;

/*
 * The entry point of every hook library (hook_library.c). The engine looks it
 * up by name and calls it once, right after loading the library; the library
 * registers its hooks through `api`. It returns 0, or -1 when the library was
 * built for a table that this engine does not have.
 */
int firmware_hooks_init(const HookLibraryApi *api) __attribute__((visibility("default")));

#endif
