from control import Control, Pace

control = Control()

import jax
import jax.numpy as jnp
import numpy

device = jax.devices()[0]
if device.platform != "tpu":
    raise SystemExit(f"JAX uses {device.platform}, not a TPU")

job = jax.jit(lambda x: x @ x * 0.5 + 0.5)
values = jax.device_put(jnp.full((512, 512), 0.5, jnp.float32), device)
job(values).block_until_ready()

pace = None


def jobs(count, rate):
    work = Pace(rate)
    while work.count < count:
        work.wait()
        job(values).block_until_ready()
        work.count += 1
    return f"{work.count} {work.seconds():.1f}"


def copies(count):
    data = numpy.zeros(1 << 20, numpy.float32)
    for number in range(count):
        data[0] = number
        if numpy.asarray(jax.device_put(data, device).block_until_ready())[0] != number:
            raise RuntimeError("the copy is wrong")
    return count


def loop(rate):
    global pace
    pace = Pace(rate)
    return rate


def stop():
    global pace
    count, pace = pace.count if pace else 0, None
    return count


def idle():
    if not pace or not pace.due():
        return False
    job(values).block_until_ready()
    pace.count += 1
    return True


control.ready(f"{device.device_kind}, JAX {jax.__version__}, {len(jax.local_devices())} TPU")
control.serve({"jobs": jobs, "copies": copies, "loop": loop, "stop": stop}, idle)
