# The local name model with one worker: idle threads that spin, or sleep

Speed and processor time of the proxy with one worker and its local name model on, with
`ONNX_ALLOW_SPINNING=true` (the default with one worker at the time) and `false`. One machine, 28 December 2026.

**Note, 28 December 2026:** the default was changed after these measurements. The idle threads now sleep at
once with one worker too, and `ONNX_ALLOW_SPINNING=true` brings spinning back. The tables were measured before
the change, with the setting given by hand in both directions.

| File | What it is |
| :--- | :--- |
| `stub.py` | The stub provider. It sends headers and body in one write. |
| `texts.py` | The request texts, made from fixed seeds. All names and facts are invented. |
| `cell.py` | One cell, in the client container: stub provider, clients, and the processor time of the proxy. |
| `rounds.py` | All cells in the order they were measured, with the load of the host before each. |
| `findings.py` | What the engine finds on the texts, and the comparison of two such files. |
| `table.py` | The tables below, from the raw file. |
| `results/` | The raw output, as it was written. |

**The stub is corrected.** At the time of these runs `../cell.py` sent the reply in two packets, and the second one waited about
40 ms for an acknowledgement on a lone request with one worker. All numbers here use `stub.py`.

## Results

Each cell shows three pairs in the order they were measured: on, off, on, off, on, off. The last column
compares off with on, pair by pair. It says "not shown" when the three pairs do not point the same way.

### Requests per second

| Characters | CPUs | Clients | Spinning on | Spinning off | Off against on |
| :--- | ---: | ---: | :--- | :--- | :--- |
| committed mix | 2 | 1 | 32.9, 33.35, 34.08 | 62.58, 59.03, 59.23 | +74% to +90% |
| committed mix | 2 | 8 | 38.42, 39.99, 39.42 | 83.62, 84.7, 81.73 | +107% to +118% |
| committed mix | 4 | 1 | 69.36, 72.1, 68.56 | 57.05, 55.74, 57.8 | -16% to -23% |
| committed mix | 4 | 8 | 79.93, 85.07, 82.88 | 101.46, 98.6, 100.58 | +16% to +27% |
| 300 | 2 | 1 | 33.38, 31.15, 32.32 | 54.93, 57.95, 54.23 | +65% to +86% |
| 300 | 2 | 8 | 39.8, 39.63, 38.87 | 81.45, 82.61, 80.2 | +105% to +108% |
| 300 | 4 | 1 | 73.05, 70.09, 70.96 | 54.06, 54.89, 58.1 | -18% to -26% |
| 300 | 4 | 8 | 86.12, 82.36, 86.47 | 105.1, 105.17, 102.79 | +19% to +28% |
| 4,000 | 2 | 1 | 2.91, 2.67, 2.46 | 4.96, 5.08, 4.77 | +70% to +94% |
| 4,000 | 2 | 8 | 4.26, 4.06, 4.2 | 5.04, 4.8, 4.82 | +15% to +18% |
| 4,000 | 4 | 1 | 6.13, 5.61, 6.15 | 5.14, 5.45, 4.59 | -3% to -25% |
| 4,000 | 4 | 8 | 9.06, 9.47, 8.61 | 10.61, 9.78, 9.89 | +3% to +17% |
| 16,000 | 2 | 1 | 0.77, 0.78, 0.77 | 1.35, 1.4, 1.16 | +51% to +79% |
| 16,000 | 2 | 8 | 1.12, 1.15, 1.09 | 1.33, 1.29, 1.11 | +2% to +19% |
| 16,000 | 4 | 1 | 1.55, 1.64, 1.8 | 1.41, 1.46, 1.53 | -9% to -15% |
| 16,000 | 4 | 8 | 2.23, 2.32, 2.43 | 2.62, 2.68, 2.69 | +11% to +17% |

### p50, ms

| Characters | CPUs | Clients | Spinning on | Spinning off | Off against on |
| :--- | ---: | ---: | :--- | :--- | :--- |
| committed mix | 2 | 1 | 13.5, 13.4, 13.3 | 13.1, 13.9, 14.0 | not shown |
| committed mix | 2 | 8 | 191.7, 186.6, 188.9 | 72.2, 72.8, 75.1 | -60% to -62% |
| committed mix | 4 | 1 | 11.6, 11.2, 12.1 | 14.4, 14.4, 14.0 | +16% to +29% |
| committed mix | 4 | 8 | 89.9, 84.3, 85.7 | 69.9, 71.9, 70.7 | -15% to -22% |
| 300 | 2 | 1 | 15.0, 16.3, 15.4 | 18.1, 17.0, 18.2 | +4% to +21% |
| 300 | 2 | 8 | 199.8, 200.3, 202.7 | 97.9, 96.6, 99.2 | -51% to -52% |
| 300 | 4 | 1 | 13.1, 13.7, 13.4 | 18.3, 18.3, 17.1 | +28% to +40% |
| 300 | 4 | 8 | 91.7, 95.7, 90.9 | 74.9, 75.1, 76.6 | -16% to -22% |
| 4,000 | 2 | 1 | 325.1, 383.6, 397.6 | 202.7, 193.8, 208.8 | -38% to -49% |
| 4,000 | 2 | 8 | 1892.0, 1992.0, 1913.8 | 1613.0, 1708.3, 1674.5 | -13% to -15% |
| 4,000 | 4 | 1 | 157.4, 165.3, 157.6 | 193.1, 179.8, 213.1 | +9% to +35% |
| 4,000 | 4 | 8 | 883.1, 847.2, 925.5 | 773.6, 828.2, 827.3 | -2% to -12% |
| 16,000 | 2 | 1 | 1300.4, 1294.7, 1304.0 | 731.0, 708.8, 857.2 | -34% to -45% |
| 16,000 | 2 | 8 | 7248.3, 6903.4, 7403.0 | 6343.5, 6432.5, 7394.6 | -0% to -12% |
| 16,000 | 4 | 1 | 624.0, 568.5, 549.6 | 694.2, 645.8, 641.4 | +11% to +17% |
| 16,000 | 4 | 8 | 3516.2, 3427.3, 3269.3 | 3032.6, 3028.2, 2968.1 | -9% to -14% |

### p95, ms

| Characters | CPUs | Clients | Spinning on | Spinning off | Off against on |
| :--- | ---: | ---: | :--- | :--- | :--- |
| committed mix | 2 | 1 | 76.2, 78.7, 74.3 | 33.3, 34.5, 33.9 | -54% to -56% |
| committed mix | 2 | 8 | 368.2, 351.9, 364.2 | 198.5, 198.2, 196.5 | -44% to -46% |
| committed mix | 4 | 1 | 27.4, 26.0, 29.7 | 36.2, 36.9, 37.3 | +26% to +42% |
| committed mix | 4 | 8 | 173.6, 160.1, 169.9 | 139.7, 139.8, 142.0 | -13% to -20% |
| 300 | 2 | 1 | 67.1, 68.7, 69.8 | 19.7, 18.9, 20.8 | -70% to -72% |
| 300 | 2 | 8 | 274.8, 278.6, 284.1 | 128.0, 121.5, 127.7 | -53% to -56% |
| 300 | 4 | 1 | 17.4, 17.4, 18.7 | 21.0, 20.4, 19.5 | +4% to +21% |
| 300 | 4 | 8 | 119.4, 123.9, 118.6 | 91.1, 91.8, 95.9 | -19% to -26% |
| 4,000 | 2 | 1 | 382.0, 414.8, 488.5 | 222.0, 221.9, 240.4 | -42% to -51% |
| 4,000 | 2 | 8 | 2229.2, 2377.6, 2317.8 | 2102.4, 2193.6, 2295.6 | -1% to -8% |
| 4,000 | 4 | 1 | 210.0, 263.2, 209.0 | 224.8, 218.5, 276.3 | not shown |
| 4,000 | 4 | 8 | 1007.4, 937.5, 1083.9 | 870.2, 963.5, 932.0 | not shown |
| 16,000 | 2 | 1 | 1392.9, 1382.3, 1373.0 | 790.9, 755.0, 982.7 | -28% to -45% |
| 16,000 | 2 | 8 | 8092.8, 7599.3, 8522.1 | 7278.4, 7316.0, 8398.6 | -1% to -10% |
| 16,000 | 4 | 1 | 718.7, 754.8, 598.4 | 849.5, 786.8, 776.9 | +4% to +30% |
| 16,000 | 4 | 8 | 4200.1, 3738.0, 3535.1 | 3369.3, 3342.8, 3352.0 | -5% to -20% |

### CPU ms per request

| Characters | CPUs | Clients | Spinning on | Spinning off | Off against on |
| :--- | ---: | ---: | :--- | :--- | :--- |
| committed mix | 2 | 1 | 61.2, 60.4, 59.2 | 24.1, 24.6, 25.3 | -57% to -61% |
| committed mix | 2 | 8 | 52.1, 50.1, 50.9 | 23.2, 22.9, 23.9 | -53% to -55% |
| committed mix | 4 | 1 | 55.7, 53.6, 56.2 | 25.1, 26.0, 25.4 | -51% to -55% |
| committed mix | 4 | 8 | 47.1, 44.4, 45.3 | 22.8, 23.4, 23.0 | -47% to -52% |
| 300 | 2 | 1 | 60.3, 64.8, 62.6 | 26.2, 26.4, 26.7 | -57% to -59% |
| 300 | 2 | 8 | 50.3, 50.6, 51.6 | 24.6, 24.2, 25.0 | -51% to -52% |
| 300 | 4 | 1 | 52.9, 55.2, 54.2 | 28.3, 27.0, 26.8 | -47% to -51% |
| 300 | 4 | 8 | 44.0, 46.0, 43.7 | 24.2, 24.1, 24.6 | -44% to -48% |
| 4,000 | 2 | 1 | 689.2, 750.2, 814.8 | 367.2, 371.8, 406.7 | -47% to -50% |
| 4,000 | 2 | 8 | 469.7, 493.0, 476.9 | 397.3, 417.1, 415.2 | -13% to -15% |
| 4,000 | 4 | 1 | 646.5, 696.0, 640.2 | 387.2, 366.8, 442.3 | -31% to -47% |
| 4,000 | 4 | 8 | 438.2, 419.5, 460.7 | 373.1, 403.8, 399.9 | -4% to -15% |
| 16,000 | 2 | 1 | 2602.3, 2565.7, 2603.0 | 1457.0, 1409.3, 1689.0 | -35% to -45% |
| 16,000 | 2 | 8 | 1791.6, 1735.6, 1838.1 | 1503.1, 1548.7, 1804.3 | -2% to -16% |
| 16,000 | 4 | 1 | 2521.7, 2308.7, 2202.7 | 1508.3, 1395.3, 1399.3 | -36% to -40% |
| 16,000 | 4 | 8 | 1779.4, 1711.4, 1638.6 | 1513.5, 1477.6, 1475.1 | -10% to -15% |

- **2 CPUs:** requests per second are higher with spinning off in every pair, with 1 client and with 8.
- **4 CPUs, 8 clients:** higher with spinning off in every pair.
- **4 CPUs, 1 client:** a lone request takes longer with spinning off. Median: 2 to 5 ms with the committed mix and
  with 300 characters, 14 to 56 ms with 4,000, 70 to 92 ms with 16,000.
- **Processor time per request:** lower with spinning off in every pair.
- **Findings:** 1,429 texts, 0 texts differ (`results/findings.txt`).

No request failed, and the probe name never reached the stub. The host was at 0.0% to 1.2% before each cell.

## Setup

- **Host:** a virtual machine with 4 CPUs of an Intel Xeon at 2.10 GHz, 15 GB of memory, Linux 6.18, Docker 29.10.2.
- **Container:** the image of [`../Dockerfile`](../Dockerfile), with ONNX Runtime 1.32.0. Only the container of the proxy
  has the limit (`docker run --cpus=2` or `--cpus=4`). The clients and the stub run in a second container without a
  limit, and used at most 0.08 CPUs.
- **Model:** the one of [`../README.md`](../README.md#setup), with the same SHA-256 values.
- **Texts:** the committed mix is the synthetic test set of `benchmarks/scorecard`, 84 characters long on average. The
  others are English prose of at most 300, 4,000 and 16,000 characters, with 1, 5 and 8 sentences that hold a name.
- **Requests per cell:** 290, 200, 60 and 30 with 1 client, 1,159, 800, 240 and 80 with 8 clients, after a warm-up.
- **Code:** commit `894cbd1`.

## Run it again

From the repository root, with Docker and `pip install psutil`. `MODEL` is a folder with `model.onnx` and
`tokenizer.json`. Run nothing else on the machine meanwhile. It takes about 50 minutes.

```bash
MODEL=/path/to/model; HERE=benchmarks/name-model-workers/one-worker; mkdir -p run/out
docker build -t name-model-workers benchmarks/name-model-workers
python $HERE/rounds.py . "$MODEL" run/rounds.jsonl 300 4000 16000 scorecard
python $HERE/table.py run/rounds.jsonl

for spinning in true false; do
  docker run --rm -e ONNX_ALLOW_SPINNING=$spinning -v "$PWD:/src:ro" -v "$PWD/$HERE:/bench:ro" \
    -v "$MODEL:/model:ro" -v "$PWD/run/out:/out" name-model-workers python /bench/findings.py $spinning.json
done
python $HERE/findings.py run/out/true.json run/out/false.json
```

## Not measured

- A machine that has only 2 CPUs. `--cpus=2` limits the processor time, and the container still sees the 4 CPUs of the host.
- Machines with more than 4 CPUs, other models, streamed replies and a real provider.
- With 4,000 and 16,000 characters the cells are short (30 to 240 requests), so their p95 rests on few requests.
