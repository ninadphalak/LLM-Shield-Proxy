---
title: Names in European languages
description: How many names the proxy finds in German, French, Spanish, Italian, Dutch and Polish with its local name model, what it misses, and the settings to turn it on.
---

# Names in European Languages

[⬅️ Back to Features Catalog](/docs/features-overview)

With the default settings the proxy sends names of people as written, in every language. It finds them
only with a name model or a name service that you set up. This page gives the settings and says what the
local name model found in seven languages.

In short: the model finds nearly every first and last name written the usual way in a sentence. It finds
almost no name in lower case and fewer than half in capitals. Do not rely on it for text that people type in a hurry.

## Turn it on

The [Tier 3 page](tier-3-quantized-onnx-bert-ner.md#turn-on-the-model-ci-tests) has the steps to
download the model and check it. Then set:

```dotenv
ENABLE_TIER3_ONNX_NER=true
ONNX_MODEL_PATH=/srv/llm-shield/names/model.onnx   # tokenizer.json beside it
```

- **No language setting.** One model reads all the languages. A text can mix them.
- **No text leaves the proxy for this.** The model runs inside it.
- **A name service as well.** Set `NER_PLUGIN_URL` to one that knows your language, and
  `NER_PLUGIN_LANGUAGE` to that language (`en` by default). With both on, a name that either one finds is
  replaced. No service was measured for this page. See [Bring Your Own Name Model](bring-your-own-name-model.md).
- **Words that must stay.** The model also takes companies, places and some headings for names.
  List those you want to keep in [`REDACTION_ALLOW_VALUES`](supported-pii-types.md#values-and-types-you-keep),
  for example `REDACTION_ALLOW_VALUES=Nordwerk,Payroll`. A name that equals an entry is then sent too.

## What it finds

A name counts as found only when every letter of it is replaced. In the other two columns the provider
receives letters of the name.

<!-- results: names -->
| Language | Names | Found whole | Found in part | Missed |
| :--- | ---: | ---: | ---: | ---: |
| German | 156 | 117 (75%) | 9 | 30 |
| French | 156 | 129 (83%) | 4 | 23 |
| Spanish | 156 | 128 (82%) | 7 | 21 |
| Italian | 156 | 127 (81%) | 8 | 21 |
| Dutch | 156 | 119 (76%) | 15 | 22 |
| Polish | 156 | 133 (85%) | 3 | 20 |
| English | 156 | 131 (84%) | 4 | 21 |
<!-- end -->

How the name is written matters more than the language:

<!-- results: kinds -->
| Found whole | German | French | Spanish | Italian | Dutch | Polish | English |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| First and last name in a sentence | 59 of 60 | 60 of 60 | 60 of 60 | 60 of 60 | 59 of 60 | 59 of 60 | 59 of 60 |
| Last name after a title (Mr., Frau, pani) | 19 of 24 | 24 of 24 | 23 of 24 | 20 of 24 | 21 of 24 | 23 of 24 | 24 of 24 |
| First name alone | 20 of 24 | 23 of 24 | 23 of 24 | 24 of 24 | 20 of 24 | 22 of 24 | 24 of 24 |
| In a form or a signature | 12 of 18 | 16 of 18 | 18 of 18 | 16 of 18 | 14 of 18 | 18 of 18 | 18 of 18 |
| Last name or whole name in capitals | 7 of 12 | 5 of 12 | 4 of 12 | 5 of 12 | 5 of 12 | 9 of 12 | 6 of 12 |
| All in lower case, as in a chat | 0 of 18 | 1 of 18 | 0 of 18 | 2 of 18 | 0 of 18 | 2 of 18 | 0 of 18 |
<!-- end -->

- **Lower case and capitals** are where it fails: `sabine hofmann`, `KONTO VON OLENA BONDARENKO`.
- **Short last names that are also words** are missed after a title in German: `Frau Groß`, `Herr Weiß`.
- **Parts such as `von`, `van 't` and `Lo`** can stay behind when the rest of the name is replaced.
- **Polish** is not on the model's own list of languages. Full names are found nearly as often as in the others, also
  with case endings (`Łukasza Zielińskiego`).

## What it replaces by mistake

<!-- results: mistakes -->
| Language | Texts without a name: ordinary word replaced | Texts with a name: ordinary word replaced too | Companies and places replaced |
| :--- | ---: | ---: | ---: |
| German | 0 of 26 | 10 of 156 | 11 of 12 |
| French | 2 of 26 | 11 of 156 | 12 of 12 |
| Spanish | 1 of 26 | 31 of 156 | 12 of 12 |
| Italian | 1 of 26 | 39 of 156 | 12 of 12 |
| Dutch | 1 of 26 | 7 of 156 | 12 of 12 |
| Polish | 1 of 26 | 21 of 156 | 12 of 12 |
| English | 1 of 26 | 6 of 156 | 12 of 12 |
<!-- end -->

- **Beside a name**, it often takes the word next to it: a title (`Sr.`, `M.`), a greeting (`Ciao`) or the next heading of a form
  (`Estado`, `Reparto`). The reply gets the words back. The provider does not see them.
- **Companies and places** are nearly always replaced, as if they were people.

## What the provider sees

- The stand-in for a name is an English first name, such as `Laura`, in every language.
- Each spelling is a value of its own. `Anna Kowalska`, `Anny Kowalskiej` and `Anną Kowalską` get three stand-ins, so the
  model reads about three people. The same goes for `Frau Hofmann` and `Sabine Hofmann`.
- A model that writes in Polish can add an ending to a stand-in (`Larry` becomes `Larryowi`). Then the real name does not
  come back in that place.

## How it was measured

- **Texts:** 1,274 short made-up texts, the same sentences in each language. 156 in each hold one name, 26 hold none. The names
  are invented, 12 for each language, and two of the 12 are common among people who moved there. They were written for this test and no
  native speaker has reviewed them.
- **Model:** the quantized `Xenova/distilbert-base-multilingual-cased-ner-hrl` that CI tests, with the proxy code of 1 January 2027, which 1.18.0 will
  hold. Up to 1.17.0 a name of which the model found a part was replaced in part: 24 more of the 1,092 names.
- **Limits:** short sentences in ordinary business language. Long mails, tables, spoken text and spelling mistakes were not measured,
  and no other model was. Test it on texts like your own before you rely on it.

The texts, the script and every finding are in
[`benchmarks/european-names`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/benchmarks/european-names/README.md).

## Related tests

[`tests/test_names_in_european_languages.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_names_in_european_languages.py)
holds this page equal to the results.
[`tests/test_tier3_onnx_ner.py`](https://github.com/ninadphalak/LLM-Shield-Proxy/blob/main/tests/test_tier3_onnx_ner.py) runs the model
on these texts in CI and fails when it finds clearly fewer names.
