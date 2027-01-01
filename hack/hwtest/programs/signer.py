import re
import sys

block = sys.stdin.buffer.read()[4096:4096 + 6560]
texts = []

for name in re.finditer(rb"\x06\x03\x55\x04.[\x0c\x13\x14\x16](.)", block, re.DOTALL):
    text = block[name.end():name.end() + name[1][0]].decode("ascii", "replace")
    if text.isprintable() and text.isascii():
        texts.append(text)

print(", ".join(dict.fromkeys(texts)) or "no readable certificate")
