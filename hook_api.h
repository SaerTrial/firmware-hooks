/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Everything a firmware hook may call. Each call behaves the same in the
 * fuzzer and in the concolic executor, so one hook serves both engines.
 *
 * Hooks are built into a hook library, firmware-hooks.so, that each engine
 * loads at startup. The calls reach the engine through the table it hands the
 * library (hook_library.h), so this header needs no QEMU header.
 */
#ifndef FIRMWARE_HOOKS_HOOK_API_H
#define FIRMWARE_HOOKS_HOOK_API_H

#include "hook_library.h"

/* The engine's calls and the hook queue (hook_library.c). Hidden, so that
 * every library loaded into one engine keeps its own. */
extern const HookLibraryApi *hook_engine __attribute__((visibility("hidden")));
void hook_register(const char *name, hook_fn fn) __attribute__((visibility("hidden")));

/*
 * Define a hook and register it under its own name, which is the name a
 * configuration uses:  FIRMWARE_HOOK(uart_recv) { ... }  <->  "hook": "uart_recv".
 * Registration runs when the engine loads the library, so configurations are
 * checked at startup.
 */
#define FIRMWARE_HOOK(name)                                             \
    static void name(CPUState *cs);                                     \
    static void __attribute__((constructor)) name##_register(void)      \
    {                                                                   \
        hook_register(#name, name);                                     \
    }                                                                   \
    static void name(CPUState *cs)

/* Calling convention of the hooked function (hooks/<arch>/abi.c in the engine). */
static inline uint64_t hook_arg(CPUState *cs, unsigned n)   /* n-th integer argument */
{
    return hook_engine->arg(cs, n);
}

static inline void hook_set_ret(CPUState *cs, uint64_t val) /* return value */
{
    hook_engine->set_ret(cs, val);
}

static inline uint64_t hook_read_reg(CPUState *cs, unsigned reg)
{
    return hook_engine->read_reg(cs, reg);
}

static inline void hook_write_reg(CPUState *cs, unsigned reg, uint64_t val)
{
    hook_engine->write_reg(cs, reg, val);
}

/* Register number for a name such as "r0" or "sp"; -1 if unknown. */
static inline int hook_reg_index(const char *name)
{
    return hook_engine->reg_index(name);
}

/* Guest memory. Reads keep MMIO side effects, as a guest load would. */
static inline void hook_read_mem(CPUState *cs, vaddr addr, void *buf, size_t len)
{
    hook_engine->read_mem(cs, addr, buf, len);
}

static inline void hook_write_mem(CPUState *cs, vaddr addr, const void *buf, size_t len)
{
    hook_engine->write_mem(cs, addr, buf, len);
}

/*
 * Take the next `len` input bytes and store them at guest `addr`, which must be
 * writable RAM. Input byte k lands in guest memory unchanged in both engines,
 * and the concolic executor also marks it as symbolic byte k of the input
 * file. Running out of input ends the run, as for an MMIO read.
 */
static inline void hook_input_to_guest(CPUState *cs, vaddr addr, size_t len)
{
    hook_engine->input_to_guest(cs, addr, len);
}

/* Write to the engine's log (-d afl_fuzzing_log / -d concolic_replay). */
static inline void __attribute__((format(printf, 1, 2))) hook_log(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    hook_engine->vlog(fmt, ap);
    va_end(ap);
}

#endif
