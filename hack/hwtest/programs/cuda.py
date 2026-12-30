import ctypes
import time

from control import Control

MIB = 1 << 20

control = Control()
cuda = ctypes.CDLL("libcuda.so.1")
allocations = []
steps = None


def call(name, *arguments):
    code = getattr(cuda, name)(*arguments)
    if code:
        text = ctypes.c_char_p()
        cuda.cuGetErrorName(code, ctypes.byref(text))
        raise RuntimeError(f"{name} returned {code} {(text.value or b'').decode()}")


def total():
    return sum(size for _, size in allocations)


def alloc(size):
    pointer = ctypes.c_uint64()
    call("cuMemAlloc_v2", ctypes.byref(pointer), ctypes.c_size_t(size * MIB))
    call("cuMemsetD8_v2", pointer, ctypes.c_ubyte(1), ctypes.c_size_t(size * MIB))
    allocations.append((pointer, size))
    return total()


def free():
    while allocations:
        call("cuMemFree_v2", allocations[-1][0])
        allocations.pop()
    return total()


def loop(size, limit, seconds):
    global steps
    free()
    steps = (size, limit, seconds, [time.monotonic()])
    return total()


def stop():
    global steps
    steps = None
    return free()


def idle():
    if steps:
        size, limit, seconds, due = steps
        if time.monotonic() >= due[0]:
            due[0] += seconds
            if total() + size > limit:
                free()
            else:
                alloc(size)
    return False


device, context, version = ctypes.c_int(), ctypes.c_void_p(), ctypes.c_int()
name = ctypes.create_string_buffer(100)
call("cuInit", 0)
call("cuDriverGetVersion", ctypes.byref(version))
call("cuDeviceGet", ctypes.byref(device), 0)
call("cuDeviceGetName", name, len(name), device)
call("cuDevicePrimaryCtxRetain", ctypes.byref(context), device)
call("cuCtxSetCurrent", context)

control.ready(f"{name.value.decode()}, CUDA {version.value // 1000}.{version.value % 1000 // 10}")
control.serve({"alloc": alloc, "free": free, "loop": loop, "stop": stop}, idle)
