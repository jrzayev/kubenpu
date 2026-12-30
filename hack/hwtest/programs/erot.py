import mmap
import os
import sys
import time

GRANT = 0x1400 // 4
VALID, REQUEST, ALLOW = 0x8, 0x10, 0x20

resource = os.open(f"/sys/bus/pci/devices/{sys.argv[1]}/resource0", os.O_RDWR | os.O_SYNC)
registers = memoryview(mmap.mmap(resource, 0x2000)).cast("I")

before = registers[GRANT]
if not before & VALID:
    sys.exit(f"not possible, the GPU has no eRoT, register {before:#x}")

start = time.monotonic()
registers[GRANT] = before | REQUEST
while not registers[GRANT] & ALLOW and time.monotonic() < start + 5:
    time.sleep(0.01)

after = registers[GRANT]
state = "granted" if after & ALLOW else "not granted"
print(f"EEPROM access {state} after {(time.monotonic() - start) * 1000:.0f} ms, register {before:#x}, then {after:#x}")
