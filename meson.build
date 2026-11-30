# The hook libraries. Each engine's top-level meson.build includes this file
# with subdir('hooks'), so a plain `ninja` builds them into build/hooks/, next
# to the engine binary, where core.c loads them. `ninja install` puts them in
# QEMU's module directory.
#
# Nothing here includes a QEMU header: hook_api.h reaches the engine through
# the table that core.c hands each library (hook_library.h).

# firmware-hooks.so: the hooks in hooks.c. The engine always loads it.
shared_module('firmware-hooks',
              files('hooks.c', 'hook_library.c'),
              name_prefix: '',
              gnu_symbol_visibility: 'hidden',
              install: true,
              install_dir: qemu_moddir)

# firmware-hooks-python.so: runs hooks written in Python. The engine loads it
# when a configuration lists .py files in "hook_files". It needs Python's
# headers and library (Debian and Ubuntu: python3-dev).
python_embed = dependency('python3-embed', required: false, include_type: 'system')
if python_embed.found()
  shared_module('firmware-hooks-python',
                files('hook_python.c', 'hook_library.c'),
                dependencies: [python_embed, cc.find_library('dl', required: false)],
                name_prefix: '',
                gnu_symbol_visibility: 'hidden',
                install: true,
                install_dir: qemu_moddir)
else
  warning('Python hooks are off: python3-embed was not found. Install python3-dev ' +
          'to run the .py files in "hook_files".')
endif
