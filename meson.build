# The hook library, firmware-hooks.so: the hooks in hooks.c. Each engine's
# top-level meson.build includes this file with subdir('hooks'), so a plain
# `ninja` builds the library into build/hooks/, next to the engine binary, where
# core.c loads it at startup. `ninja install` puts it in QEMU's module directory.
#
# Nothing here includes a QEMU header: hook_api.h reaches the engine through
# the table that core.c hands the library (hook_library.h).
shared_module('firmware-hooks',
              files('hooks.c', 'hook_library.c'),
              name_prefix: '',
              gnu_symbol_visibility: 'hidden',
              install: true,
              install_dir: qemu_moddir)
