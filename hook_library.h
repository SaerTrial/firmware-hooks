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
typedef void (*hook_data_fn)(CPUState *cs, void *data);     /* a hook with its data */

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
    /* Register a hook that the engine calls as fn(cs, data). The Python
     * bridge uses it: one C function runs every Python hook. */
    void (*register_hook_data)(const char *name, hook_data_fn fn, void *data);
    /* Run fn(cs, data); a guest fault inside it (read_mem or arg reading
     * memory where nothing is mapped) ends fn there, and the guest does not
     * take it. Returns 0, or -1 after a fault. The Python bridge runs its
     * reads this way: the fault would otherwise leave the Python interpreter
     * by a longjmp, which breaks it. */
    int (*catch_fault)(CPUState *cs, hook_data_fn fn, void *data);
    /* How many bytes from addr, up to len, are writable guest RAM: where
     * write_mem and input_to_guest may write. */
    size_t (*ram_len)(CPUState *cs, vaddr addr, size_t len);
} HookLibraryApi;

/*
 * The entry point of every hook library (hook_library.c). The engine looks it
 * up by name and calls it once, right after loading the library; the library
 * registers its hooks through `api`. It returns 0, or -1 when the library was
 * built for a table that this engine does not have.
 */
int firmware_hooks_init(const HookLibraryApi *api) __attribute__((visibility("default")));

/*
 * The second entry point, only in firmware-hooks-python.so (hook_python.c).
 * The engine calls it for each .py file in the configuration's "hook_files",
 * after firmware_hooks_init(). It imports the file, whose hooks register
 * through `api`. It returns 0, or -1 after printing the Python error.
 */
int firmware_hooks_load_file(const char *path) __attribute__((visibility("default")));

#endif
