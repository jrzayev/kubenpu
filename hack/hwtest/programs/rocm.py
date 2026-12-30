import time

from control import Control

control = Control()

import torch

MIB = 1 << 20

device = torch.device("cuda:0")
allocations = []
matrix = None
work = None
steps = None


def total():
    return sum(tensor.numel() for tensor in allocations) // MIB


def alloc(size):
    allocations.append(torch.empty(size * MIB, dtype=torch.uint8, device=device))
    torch.cuda.synchronize()
    return total()


def free():
    allocations.clear()
    torch.cuda.empty_cache()
    return total()


def loop(size, limit, seconds):
    global steps
    free()
    steps = (size, limit, seconds, [time.monotonic()])
    return total()


def compute(percent):
    global matrix, work
    if matrix is None:
        matrix = torch.rand(8192, 8192, device=device)
    work = percent / 100
    return percent


def stop():
    global matrix, work, steps
    matrix = work = steps = None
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
    if not work:
        return False

    start = time.monotonic()
    while time.monotonic() - start < 0.5 * work:
        torch.mm(matrix, matrix)
        torch.cuda.synchronize()
    if work < 1:
        time.sleep(0.5 * (1 - work))
    return True


torch.zeros(1, device=device)
control.ready(f"{torch.cuda.get_device_name(0)}, PyTorch {torch.__version__}, HIP {torch.version.hip}")
control.serve({"alloc": alloc, "free": free, "loop": loop, "compute": compute, "stop": stop}, idle)
