/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Python hooks: firmware-hooks-python.so, the hook library that runs hooks
 * written in Python. An engine loads it the first time a configuration lists
 * a .py file in "hook_files", and hands it each file
 * (firmware_hooks_load_file). Every file is imported once, at startup, before
 * the fuzzer's fork server, and registers its hooks with the fwhooks module:
 *
 *     from fwhooks import hook
 *
 *     @hook                       # "hook": "hal_uart_receive" in a patch entry
 *     def hal_uart_receive(cpu):
 *         cpu.input_to_guest(cpu.arg(1), cpu.arg(2) & 0xffff)
 *         cpu.set_ret(0)
 *
 * The engine enters Python only to run a hook, at a patched address. The
 * calls on `cpu` are the calls of hook_api.h, so a Python hook behaves the
 * same as a C hook in both engines.
 */
#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <dlfcn.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include "hook_api.h"

/* ---- The cpu object ---- */

/* The `cpu` that a hook gets: the engine's CPU, while that hook runs. */
typedef struct {
    PyObject_HEAD
    CPUState *cs;               /* NULL outside a hook */
    pthread_t thread;           /* the thread that runs the hook */
} Cpu;

static Cpu *cpu;                /* the one Cpu object, handed to every hook */

/* Only the hook may use the CPU, on its own thread: a thread that the hook
 * started could otherwise reach it while the CPU's thread waits for the GIL. */
static CPUState *cpu_state(PyObject *self)
{
    Cpu *c = (Cpu *)self;

    if (!c->cs || !pthread_equal(c->thread, pthread_self())) {
        PyErr_SetString(PyExc_RuntimeError,
                        "cpu can only be used by its hook, while the hook runs");
        return NULL;
    }
    return c->cs;
}

static bool nargs_ok(const char *name, Py_ssize_t nargs, Py_ssize_t want)
{
    if (nargs != want) {
        PyErr_Format(PyExc_TypeError, "cpu.%s() takes %zd argument%s (%zd given)",
                     name, want, want == 1 ? "" : "s", nargs);
        return false;
    }
    return true;
}

/* An address or a count: a non-negative int. */
static bool get_u64(PyObject *obj, uint64_t *v)
{
    *v = PyLong_AsUnsignedLongLong(obj);
    return !(*v == (uint64_t)-1 && PyErr_Occurred());
}

/* A register or memory value: any int, kept modulo 2**64, so -1 works. */
static bool get_value(PyObject *obj, uint64_t *v)
{
    *v = PyLong_AsUnsignedLongLongMask(obj);
    return !(*v == (uint64_t)-1 && PyErr_Occurred());
}

/* A register name such as "r0", "sp" or "pc". */
static bool get_reg(PyObject *obj, unsigned *reg)
{
    const char *name = PyUnicode_Check(obj) ? PyUnicode_AsUTF8(obj) : NULL;
    int i;

    if (!name) {
        if (!PyErr_Occurred()) {
            PyErr_Format(PyExc_TypeError, "a register is named by a string such "
                         "as \"r0\", not %R", obj);
        }
        return false;
    }
    i = hook_reg_index(name);
    if (i < 0) {
        PyErr_Format(PyExc_ValueError, "unknown register %R", obj);
        return false;
    }
    *reg = i;
    return true;
}

/* ValueError: "guest 0x90000000 <what>". */
static PyObject *guest_error(uint64_t addr, const char *what)
{
    char text[24];

    snprintf(text, sizeof(text), "0x%" PRIx64, addr);
    PyErr_Format(PyExc_ValueError, "guest %s %s", text, what);
    return NULL;
}

/*
 * Engine calls that read guest memory run through the engine's catch_fault:
 * a read that faults the guest (nothing mapped there) leaves by a longjmp,
 * which must not cross the Python interpreter. It becomes a ValueError.
 */
typedef struct {
    unsigned n;
    uint64_t value;
} ArgCall;

static void arg_call(CPUState *cs, void *data)
{
    ArgCall *call = data;

    call->value = hook_arg(cs, call->n);    /* from the stack past r3 */
}

typedef struct {
    vaddr addr;
    uint8_t *buf;
    size_t len;
    volatile size_t done;       /* bytes read when a fault ends the call */
} ReadCall;

static void read_call(CPUState *cs, void *data)
{
    ReadCall *call = data;

    while (call->done < call->len) {
        hook_read_mem(cs, call->addr + call->done, call->buf + call->done, 1);
        call->done++;
    }
}

static PyObject *cpu_arg(PyObject *self, PyObject *const *args, Py_ssize_t nargs)
{
    CPUState *cs = cpu_state(self);
    ArgCall call;
    uint64_t n;

    if (!cs || !nargs_ok("arg", nargs, 1) || !get_u64(args[0], &n)) {
        return NULL;
    }
    if (n > 64) {
        return PyErr_Format(PyExc_ValueError, "cpu.arg(%llu): no such argument",
                            (unsigned long long)n);
    }
    call.n = n;
    if (hook_engine->catch_fault(cs, arg_call, &call) < 0) {
        return PyErr_Format(PyExc_ValueError, "cpu.arg(%u): the guest cannot read "
                            "this argument from its stack", call.n);
    }
    return PyLong_FromUnsignedLongLong(call.value);
}

static PyObject *cpu_set_ret(PyObject *self, PyObject *const *args, Py_ssize_t nargs)
{
    CPUState *cs = cpu_state(self);
    uint64_t v;

    if (!cs || !nargs_ok("set_ret", nargs, 1) || !get_value(args[0], &v)) {
        return NULL;
    }
    hook_set_ret(cs, v);
    Py_RETURN_NONE;
}

static PyObject *cpu_reg_read(PyObject *self, PyObject *const *args, Py_ssize_t nargs)
{
    CPUState *cs = cpu_state(self);
    unsigned reg;

    if (!cs || !nargs_ok("reg_read", nargs, 1) || !get_reg(args[0], &reg)) {
        return NULL;
    }
    return PyLong_FromUnsignedLongLong(hook_read_reg(cs, reg));
}

static PyObject *cpu_reg_write(PyObject *self, PyObject *const *args, Py_ssize_t nargs)
{
    CPUState *cs = cpu_state(self);
    unsigned reg;
    uint64_t v;

    if (!cs || !nargs_ok("reg_write", nargs, 2) || !get_reg(args[0], &reg) ||
        !get_value(args[1], &v)) {
        return NULL;
    }
    hook_write_reg(cs, reg, v);
    Py_RETURN_NONE;
}

static PyObject *cpu_mem_read(PyObject *self, PyObject *const *args, Py_ssize_t nargs)
{
    CPUState *cs = cpu_state(self);
    uint64_t addr, size;
    PyObject *bytes;

    if (!cs || !nargs_ok("mem_read", nargs, 2) || !get_u64(args[0], &addr) ||
        !get_u64(args[1], &size)) {
        return NULL;
    }
    if (size > (uint64_t)PY_SSIZE_T_MAX) {
        return PyErr_NoMemory();
    }
    bytes = PyBytes_FromStringAndSize(NULL, size);
    if (bytes) {
        ReadCall call = { addr, (uint8_t *)PyBytes_AS_STRING(bytes), size, 0 };

        if (hook_engine->catch_fault(cs, read_call, &call) < 0) {
            Py_DECREF(bytes);
            return guest_error(addr + call.done, "cannot be read");
        }
    }
    return bytes;
}

static PyObject *cpu_mem_write(PyObject *self, PyObject *const *args, Py_ssize_t nargs)
{
    CPUState *cs = cpu_state(self);
    uint64_t addr;
    Py_buffer data;
    size_t ram;

    if (!cs || !nargs_ok("mem_write", nargs, 2) || !get_u64(args[0], &addr) ||
        PyObject_GetBuffer(args[1], &data, PyBUF_SIMPLE) < 0) {
        return NULL;
    }
    ram = hook_engine->ram_len(cs, addr, data.len);
    if (ram == (size_t)data.len) {
        hook_write_mem(cs, addr, data.buf, data.len);
    }
    PyBuffer_Release(&data);
    if (ram < (size_t)data.len) {
        return guest_error(addr + ram, "is not writable RAM");
    }
    Py_RETURN_NONE;
}

static PyObject *cpu_input_to_guest(PyObject *self, PyObject *const *args,
                                    Py_ssize_t nargs)
{
    CPUState *cs = cpu_state(self);
    uint64_t addr, size, ram;

    if (!cs || !nargs_ok("input_to_guest", nargs, 2) || !get_u64(args[0], &addr) ||
        !get_u64(args[1], &size)) {
        return NULL;
    }
    ram = hook_engine->ram_len(cs, addr, size);
    if (ram < size) {                       /* before any input is taken */
        return guest_error(addr + ram, "is not writable RAM");
    }
    hook_input_to_guest(cs, addr, size);
    Py_RETURN_NONE;
}

#define FASTCALL(fn) ((PyCFunction)(void (*)(void))(fn))

static PyMethodDef cpu_methods[] = {
    {"arg", FASTCALL(cpu_arg), METH_FASTCALL,
     "arg(n): the n-th integer argument of the hooked function, from 0."},
    {"set_ret", FASTCALL(cpu_set_ret), METH_FASTCALL,
     "set_ret(value): the value the hooked function returns."},
    {"reg_read", FASTCALL(cpu_reg_read), METH_FASTCALL,
     "reg_read(name): a register, named as in \"r0\", \"sp\", \"lr\" or \"pc\"."},
    {"reg_write", FASTCALL(cpu_reg_write), METH_FASTCALL,
     "reg_write(name, value): set a register. It now holds a plain value."},
    {"mem_read", FASTCALL(cpu_mem_read), METH_FASTCALL,
     "mem_read(address, size): guest memory, as bytes. MMIO reads have their "
     "side effects, as a guest load would. Memory that the guest cannot read "
     "raises ValueError."},
    {"mem_write", FASTCALL(cpu_mem_write), METH_FASTCALL,
     "mem_write(address, data): write bytes to guest RAM. They hold plain "
     "values. Memory that is not writable RAM raises ValueError."},
    {"input_to_guest", FASTCALL(cpu_input_to_guest), METH_FASTCALL,
     "input_to_guest(address, size): take the next `size` input bytes and store "
     "them in guest RAM at `address`. This is how input enters the firmware: "
     "the concolic executor marks byte k as symbolic input byte k. Running out "
     "of input ends the run."},
    {NULL},
};

static PyTypeObject CpuType = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "fwhooks.Cpu",
    .tp_basicsize = sizeof(Cpu),
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_doc = "The CPU that a hook gets. It can only be used while that hook runs.",
    .tp_methods = cpu_methods,
};

/* ---- Running hooks ---- */

static PyInterpreterState *interp;
static __thread PyThreadState *tstate;  /* this thread's, made on its first hook */

/* Take the GIL on this thread. Engines run hooks on their vCPU thread. */
static void enter(void)
{
    if (!tstate) {
        tstate = PyThreadState_New(interp);
    }
    PyEval_RestoreThread(tstate);
}

static void leave(void)
{
    PyEval_SaveThread();
}

/* The raised exception, which is no longer raised. */
static PyObject *take_error(void)
{
#if PY_VERSION_HEX >= 0x030C0000
    return PyErr_GetRaisedException();
#else
    PyObject *type, *value, *tb;

    PyErr_Fetch(&type, &value, &tb);
    PyErr_NormalizeException(&type, &value, &tb);
    if (value && tb) {
        PyException_SetTraceback(value, tb);
    }
    Py_XDECREF(type);
    Py_XDECREF(tb);
    return value;
#endif
}

/* Print the Python error and its traceback. */
static void print_error(void)
{
    fflush(stdout);
    if (PyErr_ExceptionMatches(PyExc_SystemExit)) {
        /* PyErr_Print() would end the engine. Print it as the cause of a
         * mistake, which shows where the hook called sys.exit(). */
        PyObject *exit = take_error(), *error;

        PyErr_SetString(PyExc_RuntimeError, "sys.exit() cannot end a run from a hook");
        error = take_error();
        PyException_SetCause(error, exit);
        PyErr_SetObject((PyObject *)Py_TYPE(error), error);
        Py_DECREF(error);
    }
    PyErr_Print();
    fflush(stderr);
}

typedef struct {
    PyObject *fn;
    char *name;
} PyHook;

/* Run one Python hook. An exception is a crash: the fuzzer keeps that input. */
static void run_hook(CPUState *cs, void *data)
{
    PyHook *h = data;
    PyObject *ret;

    enter();
    cpu->cs = cs;
    cpu->thread = pthread_self();
    ret = PyObject_CallOneArg(h->fn, (PyObject *)cpu);
    cpu->cs = NULL;
    if (ret && ret != Py_None) {
        PyErr_Format(PyExc_TypeError, "hook %s returned %R; set the value the "
                     "firmware gets with cpu.set_ret()", h->name, ret);
        Py_CLEAR(ret);
    }
    if (!ret) {
        print_error();
        fprintf(stderr, "hooks: the Python hook %s failed\n", h->name);
        abort();
    }
    Py_DECREF(ret);
    leave();
}

/* ---- The fwhooks module ---- */

static bool importing;          /* hook files are being imported: hooks may register */

static PyObject *fwhooks_register(PyObject *self, PyObject *const *args,
                                  Py_ssize_t nargs)
{
    const char *name;
    PyHook *h;

    if (nargs != 2 || !PyUnicode_Check(args[0]) || !PyCallable_Check(args[1])) {
        PyErr_SetString(PyExc_TypeError, "_register(name, function)");
        return NULL;
    }
    if (!importing) {
        PyErr_SetString(PyExc_RuntimeError, "hooks are registered when the engine "
                        "imports the hook files, at startup; not later");
        return NULL;
    }
    name = PyUnicode_AsUTF8(args[0]);
    if (!name) {
        return NULL;
    }
    h = PyMem_RawMalloc(sizeof(*h));
    if (!h || !(h->name = strdup(name))) {
        PyMem_RawFree(h);
        return PyErr_NoMemory();
    }
    h->fn = Py_NewRef(args[1]);     /* registered hooks live as long as the engine */
    hook_engine->register_hook_data(name, run_hook, h);
    Py_RETURN_NONE;
}

static PyObject *fwhooks_log(PyObject *self, PyObject *text)
{
    const char *s = PyUnicode_Check(text) ? PyUnicode_AsUTF8(text) : NULL;

    if (!s) {
        if (!PyErr_Occurred()) {
            PyErr_Format(PyExc_TypeError, "log() takes a string, not %R", text);
        }
        return NULL;
    }
    hook_log("%s", s);
    Py_RETURN_NONE;
}

static PyMethodDef fwhooks_methods[] = {
    {"_register", FASTCALL(fwhooks_register), METH_FASTCALL,
     "_register(name, function): register a hook; @hook calls it."},
    {"log", fwhooks_log, METH_O,
     "log(text): write text to the engine's log (-d afl_fuzzing_log or "
     "-d concolic_replay). Add the newline yourself."},
    {NULL},
};

/* The parts of fwhooks that run only at startup, written in Python. */
static const char fwhooks_source[] =
"def hook(function):\n"
"    \"\"\"Register a function as a hook under its own name, the name that a\n"
"    configuration's \"patch\" entries use. @hook(\"name\") picks another name.\"\"\"\n"
"    if isinstance(function, str):\n"
"        return lambda f: _add(function, f)\n"
"    return _add(getattr(function, '__name__', None), function)\n"
"\n"
"def _add(name, function):\n"
"    if not callable(function):\n"
"        raise TypeError(f'a hook is a function, not {function!r}')\n"
"    if not name:\n"
"        raise TypeError(f'{function!r} has no name; use @hook(\"name\")')\n"
"    _register(name, function)\n"
"    return function\n"
"\n"
"def _load(path):\n"
"    \"\"\"Import a hook file, with its own folder first on sys.path, so that\n"
"    its imports find the modules next to it. On an error, print it and\n"
"    answer False.\"\"\"\n"
"    import importlib.util, os, sys, traceback\n"
"    path = os.path.abspath(path)\n"
"    folder, file = os.path.split(path)\n"
"    name = os.path.splitext(file)[0]\n"
"    if folder in sys.path:\n"
"        sys.path.remove(folder)\n"
"    sys.path.insert(0, folder)\n"
"    if name in sys.modules:\n"
"        where = getattr(sys.modules[name], '__file__', None) or 'Python itself'\n"
"        if where == path:\n"
"            print(f'{path} is listed twice', file=sys.stderr)\n"
"        else:\n"
"            print(f'{path}: a module named {name} is already loaded, from {where}; '\n"
"                  'rename this file', file=sys.stderr)\n"
"        return False\n"
"    spec = importlib.util.spec_from_file_location(name, path)\n"
"    module = importlib.util.module_from_spec(spec)\n"
"    sys.modules[name] = module\n"
"    try:\n"
"        spec.loader.exec_module(module)\n"
"    except BaseException as error:\n"
"        del sys.modules[name]\n"
"        tb = error.__traceback__      # from the hook file on: no import machinery\n"
"        while tb and tb.tb_frame.f_code.co_filename.startswith('<'):\n"
"            tb = tb.tb_next\n"
"        traceback.print_exception(type(error), error, tb)\n"
"        return False\n"
"    return True\n";

static struct PyModuleDef fwhooks_module = {
    PyModuleDef_HEAD_INIT,
    .m_name = "fwhooks",
    .m_doc = "Firmware hooks in Python. See docs/hook-api.md in concolic-fuzzing.",
    .m_size = -1,
    .m_methods = fwhooks_methods,
};

static PyObject *fwhooks_init(void)
{
    PyObject *m = PyModule_Create(&fwhooks_module), *dict, *code, *done;

    if (!m) {
        return NULL;
    }
    dict = PyModule_GetDict(m);
    if (PyType_Ready(&CpuType) < 0 ||
        PyModule_AddObjectRef(m, "Cpu", (PyObject *)&CpuType) < 0) {
        Py_DECREF(m);
        return NULL;
    }
    code = Py_CompileString(fwhooks_source, "<fwhooks>", Py_file_input);
    done = code ? PyEval_EvalCode(code, dict, dict) : NULL;
    Py_XDECREF(code);
    if (!done) {
        Py_DECREF(m);
        return NULL;
    }
    Py_DECREF(done);
    return m;
}

/* ---- Startup and fork ---- */

static bool forking;            /* before_fork took the GIL for this fork */

/*
 * The fuzzer's fork server forks after Python has started. Python is told,
 * so that the child's Python is sound: the forking thread holds the GIL
 * across fork(). When Python itself forks (os.fork() in a hook), it does this
 * on its own.
 */
static void before_fork(void)
{
    if (PyGILState_Check()) {
        return;
    }
    enter();
    PyOS_BeforeFork();
    forking = true;
}

static void after_fork_parent(void)
{
    if (forking) {
        forking = false;
        PyOS_AfterFork_Parent();
        leave();
    }
}

static void after_fork_child(void)
{
    if (forking) {
        forking = false;
        PyOS_AfterFork_Child();
        leave();
    }
}

static PyObject *load;          /* fwhooks._load */

static bool start_python(void)
{
    PyPreConfig preconfig;
    PyConfig config;
    PyStatus status;
    PyObject *fwhooks;
    Dl_info info;

    /* The engine loads this library RTLD_LOCAL, but Python's own extension
     * modules (lib-dynload) expect libpython's symbols to be global. */
    if (dladdr((void *)Py_InitializeFromConfig, &info) && info.dli_fname) {
        dlopen(info.dli_fname, RTLD_NOW | RTLD_NOLOAD | RTLD_GLOBAL);
    }

    PyPreConfig_InitPythonConfig(&preconfig);
    preconfig.configure_locale = 0;     /* the engine's locale stays as it is */
    preconfig.utf8_mode = 1;
    status = Py_PreInitialize(&preconfig);
    if (PyStatus_Exception(status)) {
        goto fail;
    }
    if (PyImport_AppendInittab("fwhooks", fwhooks_init) < 0) {
        fprintf(stderr, "hooks: cannot add the fwhooks module to Python\n");
        return false;
    }
    PyConfig_InitPythonConfig(&config);
    config.parse_argv = 0;
    config.install_signal_handlers = 0;     /* signals stay the engine's */
    config.buffered_stdio = 0;  /* output is not lost when a run ends in _exit() */
    status = Py_InitializeFromConfig(&config);
    PyConfig_Clear(&config);
    if (PyStatus_Exception(status)) {
        goto fail;
    }

    fwhooks = PyImport_ImportModule("fwhooks");     /* this also readies CpuType */
    load = fwhooks ? PyObject_GetAttrString(fwhooks, "_load") : NULL;
    cpu = load ? PyObject_New(Cpu, &CpuType) : NULL;
    Py_XDECREF(fwhooks);
    if (!cpu) {
        print_error();
        return false;
    }
    cpu->cs = NULL;
    interp = PyInterpreterState_Get();
    tstate = PyEval_SaveThread();
    pthread_atfork(before_fork, after_fork_parent, after_fork_child);
    return true;

fail:
    fprintf(stderr, "hooks: cannot start Python: %s%s%s\n",
            status.func ? status.func : "", status.func ? ": " : "",
            status.err_msg ? status.err_msg : "");
    return false;
}

int firmware_hooks_load_file(const char *path)
{
    PyObject *ret;
    int loaded;

    if (!interp && !start_python()) {
        return -1;
    }
    enter();
    importing = true;
    ret = PyObject_CallFunction(load, "s", path);
    importing = false;
    loaded = ret ? PyObject_IsTrue(ret) : -1;
    if (loaded < 0) {
        print_error();
    }
    Py_XDECREF(ret);
    fflush(stderr);
    leave();
    return loaded > 0 ? 0 : -1;
}
