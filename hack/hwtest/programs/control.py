import os
import signal
import sys
import time


class Control:
    def __init__(self):
        self.directory = sys.argv[1]
        self.last = self.read("command").split(" ", 1)[0]
        for stop in (signal.SIGTERM, signal.SIGINT):
            signal.signal(stop, lambda *_: os._exit(0))

    def read(self, name):
        try:
            with open(os.path.join(self.directory, name)) as file:
                return file.read().strip()
        except FileNotFoundError:
            return ""

    def write(self, name, text):
        path = os.path.join(self.directory, name)
        with open(path + ".new", "w") as file:
            file.write(" ".join(str(text).split()) + "\n")
        os.replace(path + ".new", path)

    def ready(self, text):
        self.write("ready", text)
        print(text, flush=True)

    def serve(self, commands, idle=None):
        while True:
            parts = self.read("command").split()
            if len(parts) < 2 or parts[0] == self.last:
                if not idle or not idle():
                    time.sleep(0.02)
                continue

            self.last, name, *arguments = parts
            try:
                reply = f"ok {commands[name](*map(int, arguments))}"
            except Exception as error:
                reply = f"failed {type(error).__name__}: {error}"
            self.write("reply", f"{self.last} {reply[:400]}")
            print(name, *arguments, "->", reply, flush=True)


class Pace:
    def __init__(self, rate):
        self.rate = rate
        self.start = time.monotonic()
        self.count = 0

    def due(self):
        return time.monotonic() >= self.start + self.count / self.rate

    def wait(self):
        delay = self.start + self.count / self.rate - time.monotonic()
        if delay > 0:
            time.sleep(delay)

    def seconds(self):
        return time.monotonic() - self.start
