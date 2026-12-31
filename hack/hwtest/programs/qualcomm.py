import importlib.util
import os
import sys

from control import Control, Pace

control = Control()

import numpy
from tokenizers import Tokenizer

model = "/test/model"
card = int(sys.argv[2])
prompt = "<|im_start|>user\nWhat is the capital of France?<|im_end|>\n<|im_start|>assistant\n"
prefill = 32
context = 128
limit = 24
end = 2

package = importlib.util.find_spec("QEfficient").submodule_search_locations[0]
spec = importlib.util.spec_from_file_location("cloud_infer", os.path.join(package, "generation", "cloud_infer.py"))
cloud_infer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cloud_infer)

tokenizer = Tokenizer.from_file(os.path.join(model, "tokenizer.json"))
question = tokenizer.encode(prompt, add_special_tokens=False).ids
session = None
position = context
token = None
inferences = 0
pace = None


def connect():
    global session, position
    session = None
    session = cloud_infer.QAICInferenceSession(model, [card])
    session.skip_buffers([name for name in session.input_names + session.output_names if name.startswith("past_")])
    session.set_buffers({"logits": numpy.zeros((1, 1, tokenizer.get_vocab_size()), dtype=numpy.float32)})
    position = context
    return inferences


def infer(tokens, positions):
    global token, inferences
    inputs = {"input_ids": numpy.array([tokens], dtype=numpy.int64), "position_ids": numpy.array([positions], dtype=numpy.int64)}
    token = int(session.run(inputs)["logits"].argmax())
    inferences += 1


def start():
    global position
    padding = prefill - len(question)
    infer(question + [end] * padding, list(range(len(question))) + [-1] * padding)
    position = len(question)


def step():
    global position
    if position >= context - 1:
        start()
        return
    infer([token], [position])
    position += 1


def answer():
    before = inferences
    start()
    tokens = [token]
    while token != end and len(tokens) < limit:
        step()
        tokens.append(token)
    return f"{inferences - before} inferences: {tokenizer.decode(tokens)}"


def run(count):
    for _ in range(count):
        step()
    return inferences


def rate(number):
    global pace
    pace = Pace(number) if number else None
    return inferences


def idle():
    if not pace or not pace.due():
        return False
    step()
    pace.count += 1
    return True


connect()
control.ready(f"SmolLM2-135M-Instruct on card {card}")
control.serve({"connect": connect, "answer": answer, "run": run, "rate": rate}, idle)
