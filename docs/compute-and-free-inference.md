# Free open-model inference and compute accounts

`cbash` connects two halves of an AI engineering workflow under one CLI: zero-cost open-model inference endpoints and remote compute or sandbox backends.

## Free open-model inference

Run `cbash free` to inspect built-in free inference endpoints and check whether required tokens or local binaries are present on your machine.

```sh
cbash free
cbash free --json
```

Built-in free connections include:

| Entry | Provider | Default model | Auth env var |
| --- | --- | --- | --- |
| `open-research-deepseek` | `open-research` | `deepseek-ai/DeepSeek-R1` | `OPEN_RESEARCH_API_KEY` |
| `hf-qwen-coder` | `huggingface` | `Qwen/Qwen2.5-Coder-32B-Instruct` | `HF_TOKEN` |
| `openrouter-free` | `openrouter` | `openrouter/free` | `OPENROUTER_API_KEY` |
| `ollama-local` | `ollama` | `qwen2.5-coder:32b` | None (local binary) |

Running `cbash init` automatically creates ready-to-use `free-open-research`, `free-huggingface`, and `free-openrouter` profiles in `config.toml` so any connected coding tool or orchestrator can invoke them right away:

```sh
cbash run -P free-huggingface "Write a binary search in Rust"
cbash run -P free-openrouter -m google/gemma-4-31b-it:free "Explain Argon2id"
cbash run -P free-open-research "Summarize this patch"
```

Set `OPEN_RESEARCH_BASE_URL` if your lab or organization hosts its own Open Research compatible endpoint.

## Connecting compute and sandbox accounts

Add isolated compute profiles with `cbash compute add` so orchestrators and scripts can dispatch workloads across heterogeneous backends without learning nine CLIs.

```sh
# Serverless GPUs
cbash compute add modal-lab   --backend modal   --tier edu      --target lab-profile
cbash compute add hf-a10g     --backend hf-jobs --tier personal --gpu a10g-small --image python:3.12

# Training and RL
cbash compute add tinker-lab  --backend tinker  --tier edu
cbash compute add prime-rl    --backend prime-intellect --tier personal

# Sandboxes
cbash compute add vercel-dev  --backend vercel-sandbox  --tier personal --target my-project

# Clusters and HPC
cbash compute add k8s-gpu     --backend kubernetes --tier business --target prod-cluster --namespace ml-jobs
cbash compute add slurm-mit   --backend slurm      --tier edu      --partition gpu --gpu a100:2
cbash compute add ray-cluster --backend ray        --tier business --endpoint http://127.0.0.1:8265
cbash compute add or-cluster  --backend open-research --tier free
```

Preview the exact translated command and redacted environment before submitting a job:

```sh
cbash compute run -C slurm-mit --dry-run -- python train.py --epochs 10
cbash compute run -C hf-a10g   --dry-run -- python eval.py
cbash compute run -C ray-cluster --dry-run -- python worker.py
```

Every configured compute profile is automatically published in `cbash capabilities --json` under `compute_profiles` alongside `compute_providers`.
