# Local LLM Model Folder

Place local GGUF model files in this folder when using Layer 3 analysis.

The original local development machine used:

```text
qwen2.5-7b-instruct-q4_k_m.gguf
```

Model binaries are intentionally ignored by Git because they are large local runtime assets. After cloning the repository, download a compatible GGUF instruction model and point the GUI or Layer 3 command to that file.

One compatible source for the same model family is:

```text
https://huggingface.co/bartowski/Qwen2.5-7B-Instruct-GGUF
```
