import os
import shutil
import sys

output = sys.argv[1]
os.environ["HF_HOME"] = "/tmp/huggingface"
os.environ["QEFF_HOME"] = "/tmp/qeff"
sys.modules["torch_qaic"] = None

from huggingface_hub import snapshot_download
from QEfficient import QEFFAutoModelForCausalLM

path = snapshot_download(
    "HuggingFaceTB/SmolLM2-135M-Instruct",
    revision="12fd25f77366fa6b3b4b768ec3050bf629380bac",
    allow_patterns=["*.json", "model.safetensors"],
)
model = QEFFAutoModelForCausalLM.from_pretrained(path)
program = model.compile(
    prefill_seq_len=32,
    ctx_len=128,
    num_cores=14,
    num_devices=1,
    mxfp6_matmul=True,
    aic_enable_depth_first=True,
    mos=1,
)

os.makedirs(output, exist_ok=True)
shutil.copy(os.path.join(program, "programqpc.bin"), output)
shutil.copy(os.path.join(path, "tokenizer.json"), output)
