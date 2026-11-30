# Firmware hooks

Hooks that replace firmware functions in two QEMU-based engines:
`SaerTrial/triforce-qemu` (the AFL fuzzer) and `SaerTrial/concolic-executor`
(the concolic executor). Both include this repository as their `hooks`
submodule, so a hook is written once and runs in both. Each engine builds the
hooks into a library, `firmware-hooks.so`, and loads it when it starts.

The full design, with examples, is `docs/hook-api.md` in
`SaerTrial/concolic-fuzzing`.

## Files

| File | Who uses it | What it holds |
| --- | --- | --- |
| `hooks.c` | you | The hooks: `stub`, `HAL_Delay`, `uart_recv`, `uart_printf`. |
| `hook_api.h` | hooks | `FIRMWARE_HOOK`, arguments, return value, guest memory, input. No QEMU header. |
| `hook_library.h` | engines, hook libraries | The table of engine calls that an engine hands a hook library. |
| `hook_library.c` | hook libraries | Queues each `FIRMWARE_HOOK` and registers it when the engine loads the library. |
| `meson.build` | engines | Builds `hooks.c` into `firmware-hooks.so`, next to the engine binary. |
| `core.c` | engines | Loads the hook library; hook registry, `symbols`/`patch` configuration, dispatch, page-by-page copies, the tape log. |
| `arm/abi.c` | core | ARM calling convention: r0-r3 then stack, r0 return, `bx lr`. |
| `hook_engine.h` | engines | What engines call, and the five-call port they implement. |

## Add a hook

```c
/* hooks.c */
FIRMWARE_HOOK(uart_recv)                 /* the name the configuration uses */
{
    hook_input_to_guest(cs, hook_arg(cs, 1), (uint16_t)hook_arg(cs, 2));
    hook_set_ret(cs, 0);
}
```

```json
"patch": [{"addr": "0x08004d50", "hook": "uart_recv"}]
```

Nothing else: no registration table, no engine code. An unknown name in a
configuration stops both engines at startup and lists the registered hooks.

To try a change in one engine, edit `hooks/hooks.c` in its checkout and
rebuild only the library; the engine binary is not rebuilt:

```sh
ninja -C build hooks/firmware-hooks.so
```

## The hook library

`meson.build` builds `hooks.c` into `hooks/firmware-hooks.so` in the engine's
build directory, next to `qemu-system-arm`. When the machine reads its
configuration, `core.c` loads that library before it checks any `patch`
entry, so nobody has to name the library. After `ninja install`, the engine
looks for it in QEMU's module directory instead.

`hook_api.h` includes no QEMU header. Its calls reach the engine through a
table, `HookLibraryApi` in `hook_library.h`, which `core.c` hands the library's
one exported function, `firmware_hooks_init()`. The table starts with a
version and its size, so an engine refuses a library built for a different
table. Inside the library, `CPUState` is an opaque type that a hook only
passes on.

A library that cannot be used stops the engine at startup:

```text
qemu-system-arm: hooks: firmware-hooks.so is in neither .../build/hooks nor /usr/local/lib/x86_64-linux-gnu/qemu; build the engine again
qemu-system-arm: hooks: .../build/hooks/firmware-hooks.so was built for another version of the engine; rebuild it
```

## Engine port

Each engine implements the `hook_port_*` calls in `hook_engine.h`, in
`hw/<engine>/hook_port.c`: take input bytes, mark host bytes as input or as
plain values, mark a register as a plain value, and log. In the fuzzer the
marking calls are empty; in the concolic executor they update symbolic state.

The port has no architecture code. `arm/abi.c` passes a register as a pointer
into the CPU state (`&env->regs[0]`), and the port finds that register's
symbolic value from there. A new architecture needs only `<arch>/abi.c`.

## The tape log

Every read from the input file writes one line to the engine's log
(`-d afl_fuzzing_log` or `-d concolic_replay`), saying which bytes were taken
and by whom:

```text
input[1664]          hook uart_recv -> 0x2000ffe3
input[1665..1668]    MMIO 0x58023014 = 0xfcfcfcfc
```

Hook reads log themselves in `core.c`. Each engine calls `hook_log_input` for
its MMIO reads, so both engines write the same lines.

## The boot section

`core.c` also reads the optional `"boot"` section of the configuration and
judges every run's boot at each block start (`hook_boot_block`): which
`required` addresses were reached, whether an `avoid` address was, and when the
`target` is reached. With `boot.input`, reads before the target take their
bytes from that file (`hook_booting`), and the engine switches to the fuzz
input at the target. `docs/firmware-configuration.md` in `concolic-fuzzing`
describes the fields.

## Updating consumers

A hook change still goes through both engines, so that they run the same hooks:

1. Commit and push the hook change here.
2. Point the `hooks` gitlink of both QEMU forks at that same commit.
3. Record both QEMU commits in `concolic-fuzzing`. Its build script refuses to
   build when the two forks pin different hook commits.

## License

GPL-2.0-or-later, as the QEMU sources these hooks were extracted from. See
`COPYING`. Original hook author: Zhanpeng Huang.
