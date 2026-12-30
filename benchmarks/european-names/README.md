# Names in European languages

How many names of people the proxy finds in German, French, Spanish, Italian, Dutch, Polish and English
with its local name model, and what it replaces by mistake. The figures are on the page
[Names in European languages](../../website/docs/features/data-protection-pii-redaction/names-in-european-languages.md).

| File | What it is |
| :--- | :--- |
| `corpus.py` | The texts: 26 sentences with a name and 26 without in each language, and the names. All made up. |
| `measure.py` | Runs the proxy's detector on the texts, counts, and prints the tables of the page. |
| `results/name-model.json` | The measured run: versions, counts, and each finding with its place in the text. |

## Run it again

From the repository root, with the model and its checksums from the
[Tier 3 page](../../website/docs/features/data-protection-pii-redaction/tier-3-quantized-onnx-bert-ner.md#turn-on-the-model-ci-tests):

```bash
pip install ./pii-leak-benchmark
pip install -e ".[ner]"
python benchmarks/european-names/measure.py --model ~/llm-shield-ner/model.onnx --out results.json
```

## How it counts

- **Found whole:** every letter of the name is inside something the proxy replaces. In part: some letters. Missed: none.
- **Ordinary word replaced:** a letter that is in no name, organisation or place is replaced, a title such as `Sr.` included.
- **Companies and places replaced:** any part of one is replaced. They stand only in the texts without a name.

## Limits

- Each sentence with a name is used 6 times with different names, so the 156 names of a language are not 156 separate cases.
- The sentences are short and well written, apart from the lower-case ones. No native speaker has reviewed them.
- One model was measured, on one machine. Another processor can move a finding or two of a quantized model.
