import errno
import glob
import os
import sys
import time

directory, *patterns = sys.argv[1:]

while True:
    results = []
    for path in sorted(path for pattern in patterns for path in glob.glob(pattern)):
        try:
            os.close(os.open(path, os.O_RDWR))
            results.append(f"{path}=opened")
        except OSError as error:
            results.append(f"{path}={errno.errorcode.get(error.errno, error.errno)}")

    text = " ".join(results) or "no device"
    with open(os.path.join(directory, "ready.new"), "w") as file:
        file.write(text + "\n")
    os.replace(os.path.join(directory, "ready.new"), os.path.join(directory, "ready"))
    print(text, flush=True)
    time.sleep(5)
