# The local name model with several workers

Requests per second of the proxy with its local name model on, before and after the idle threads of
the model sleep at once when there is more than one worker (`ONNX_ALLOW_SPINNING`). One machine,
25 December 2026. The published sentence is in
[Tier 3, several workers](../../website/docs/features/data-protection-pii-redaction/tier-3-quantized-onnx-bert-ner.md#several-workers).

| File | What it is |
| :--- | :--- |
| `cell.py` | One cell, in a container: stub provider, the `llm-shield-proxy` command, clients. |
| `rounds.py` | All 12 cells in the order they were measured, with the host's load and free memory. |
| `findings.py` | What the engine finds on the test set, and the comparison of two such files. |
| `Dockerfile` | The Linux image, with the package versions of `results/packages.txt`. |
| `results/` | The raw output, as it was written. |

**The default since these runs:** the idle threads sleep at once with one worker too. "1 worker" below was
measured with the old default, where they spin. `ONNX_ALLOW_SPINNING=true` brings that back: set it for one
worker with spare CPUs that mostly gets one request at a time. The trade is in
[Tier 3, idle threads](../../website/docs/features/data-protection-pii-redaction/tier-3-quantized-onnx-bert-ner.md#idle-threads).

**The stub since these runs:** all figures in this file and in `results/` were measured with a stub that sent
its reply in two packets. The second one could wait about 40 ms for an acknowledgement, which a lone request
shows most. `cell.py` now sends the reply in one write, so new figures do not compare with these.

## Results

8 clients, requests per second (median time in ms), three rounds in order:

| Workers | Before | After | Raw file |
| :--- | :--- | :--- | :--- |
| 4 | 31.5 (200.1), 41.4 (156.9), 41.9 (158.4) | 97.9 (69.6), 100.0 (70.0), 94.1 (73.4) | `http-rounds-quiet.jsonl` |
| 1 | 46.7 (156.0), 48.4 (152.1), 48.6 (148.5) | 41.5 (176.7), 47.4 (155.3), 47.7 (153.0) | round 1 in `http-rounds-quiet.jsonl`, rounds 2 and 3 in `http-rounds-quiet-1worker.jsonl` |

- **1 client, 4 workers:** 17.1, 20.8 and 22.4 requests per second before, 31.5, 31.0 and 31.3 after.
- **1 worker:** the code path was the same before and after. The first pair differs by 11%, so two more pairs were run. They differ by 2%.
- **Findings:** 1,159 texts, 1,165 findings on each side, 0 texts differ (`findings.txt`).

Two more files are kept so that nothing measured is left out:

- `http-rounds-busy-host.jsonl`: a first try on 24 December, stopped after 7 cells because other jobs held the host at 100%. Its one pair with 4 workers and 8 clients shows no gain in requests (13.7 before, 13.2 after) and less processor time (1,135 and 338 ms per request).
- `http-extra-1worker-nospin.txt`: one cell with 1 worker and `ONNX_ALLOW_SPINNING=false`. Nothing is claimed from it.

In the raw files, `at` is the start of the cell in UTC. `load_before`, `load_after` (host processor load in percent) and `free_gb` were read while the cell was not running. The file of 24 December holds the two loads as `host_load_before_after`.

## Setup

- **Host:** AMD Ryzen 7 5800U, 8 cores, 16 threads, 16 GB of memory, Windows 11 Home, Docker 29.9.3 with WSL 2. The containers saw 16 processors and 7.4 GB.
- **Container:** Debian 13, Python 3.14.8, ONNX Runtime 1.32.0, tokenizers 0.23.3. All versions are in `results/packages.txt`.
- **Model:** the one the Tier 3 tests pin in `ci.yml`. SHA-256 of `model.onnx`: `24a0b98f4dd4cd92842f5a541272f86f760225a64a29928eddef14bdb2edb986`, of `tokenizer.json`: `bf1b59b7b11c95f194f51708d918eea378e09d05f84c0e1656dc5180e8117088`.
- **Texts:** the synthetic test set of [`benchmarks/scorecard`](../scorecard/README.md) (`scorecard_corpus.py`), one text per request. 8 clients send all 1,159, 1 client sends every fourth. Before that, 208 requests warm the workers up.
- **Before:** the tree of commit `e672cdee`. **After:** the same tree with this change to `llm_shield_proxy/`.

The scripts were tidied for the repository after the run: names, layout, and paths as arguments. The measured steps are the same. The image was then built from a local image of the proxy with the same Python and packages; this `Dockerfile` starts from the public Python image.

## Run it again

From the repository root, in Git Bash or a Linux shell, with Docker and `pip install psutil`. `MODEL` is a folder with `model.onnx` and `tokenizer.json`. Close other work first: a busy host hides the difference.

```bash
export MSYS_NO_PATHCONV=1   # Git Bash only
MODEL=/path/to/model; HERE=benchmarks/name-model-workers
mkdir -p run/before run/out && git archive e672cdee | tar -x -C run/before
docker build -t name-model-workers $HERE
python $HERE/rounds.py run/before . "$MODEL" run/rounds.jsonl

find_all() { docker run --rm -e _LLM_SHIELD_WORKER_PROCESSES=4 -v "$1:/src:ro" -v "$PWD/$HERE:/bench:ro" \
  -v "$MODEL:/model:ro" -v "$PWD/run/out:/out" name-model-workers python /bench/findings.py "$2"; }
find_all "$PWD/run/before" before.json && find_all "$PWD" after.json
python $HERE/findings.py run/out/before.json run/out/after.json
```

On Windows, use `$(pwd -W)` in place of `$PWD`.

## Not measured

- Other numbers of workers than 1 and 4, other machines, and other models.
- A real provider. The stub answers at once with a fixed reply, so the figures show the proxy, not a whole request.
- Long texts and streamed replies.
