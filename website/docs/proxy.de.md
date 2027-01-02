---
slug: /proxy/de
title: LLM-Shield-Proxy Schnellstart
sidebar_label: Schnellstart (Deutsch)
description: LLM-Shield-Proxy ist ein selbst betriebener Proxy für LLM-APIs. Er ersetzt personenbezogene Daten und Geheimnisse, bevor eine Anfrage den Modellanbieter erreicht, und setzt sie in der gestreamten Antwort wieder ein. In einer Minute ohne API-Schlüssel ausprobiert, mit Docker oder pip.
keywords: [personenbezogene Daten, LLM, Proxy, DSGVO, Datenmaskierung, selbst betrieben, OpenAI-kompatibel]
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

<div lang="de">

# LLM-Shield-Proxy

Diese Seite ist eine Übersetzung der [englischen Schnellstart-Seite](proxy.md). Weichen die beiden voneinander
ab, gilt die englische. Alle verlinkten Seiten und die Ausgaben des Programms sind auf Englisch. Noch hat niemand
mit Deutsch als Muttersprache diese Übersetzung geprüft. Einen Fehler gefunden?
[Bitte melden](https://github.com/ninadphalak/LLM-Shield-Proxy/issues).

LLM-Shield-Proxy ist ein HTTP-Proxy für LLM-APIs, den Sie selbst betreiben. Er ersetzt die personenbezogenen
Daten und Geheimnisse, die er erkennt (E-Mail-Adressen, Kartennummern, US-Sozialversicherungsnummern,
API-Schlüssel und mehr), bevor eine Anfrage an den Modellanbieter geht. In die Antwort setzt er die ursprünglichen
Werte wieder ein, ob gestreamt oder nicht, bevor Ihre Anwendung sie sieht. Ihre Anwendung behält das SDK von OpenAI
oder Anthropic. Sie ändert nur die Basis-URL und den Schlüssel, den sie sendet.

Namen von Personen werden nicht ersetzt, solange Sie kein
[Namensmodell und keinen Namensdienst](features/data-protection-pii-redaction/bring-your-own-name-model.md)
einrichten.

Dies ist der unterstützte Weg. Bei jedem Pull Request führt die CI die Befehle der englischen Seite mit beiden SDKs
und einem Ersatz für den Anbieter aus. [Was getestet wird und wie](what-is-tested.md) nennt die anderen Arten, den
Proxy zu betreiben, und wie jede davon getestet wird.

## Vor den Anbieter schalten {#put-it-in-front-of-your-provider}

Der Proxy braucht zwei Arten von Schlüsseln:

- `VALID_VIRTUAL_KEYS`: die Schlüssel, die Ihre Clients an den Proxy senden. Jeder andere Schlüssel erhält 401.
- Die Schlüssel Ihrer Anbieter, etwa `OPENAI_API_KEY` und `ANTHROPIC_API_KEY`: Diese sendet der Proxy an den
  Anbieter. Ihre Clients bekommen sie nie. `-e OPENAI_API_KEY` gibt dem Container den Schlüssel, der in Ihrer Shell
  schon gesetzt ist.

`sk-my-client-key` ist ein erfundener Client-Schlüssel. Er genügt, solange der Proxy wie hier nur auf `127.0.0.1`
lauscht. Ersetzen Sie ihn, bevor etwas anderes den Port erreichen kann.

Schreiben Sie in der Windows PowerShell jeden `docker`-Befehl in eine Zeile, ohne `\`.

Ein Container bedient OpenAI und Anthropic. Der Pfad, den Ihr Client aufruft, entscheidet, wohin die Anfrage geht.
Dafür ist Version 1.16.0 oder neuer nötig.

```bash
export SHIELD_ENCRYPTION_KEY=$(openssl rand -hex 32)   # once; then keep it
docker run -d --name shield -p 127.0.0.1:8000:8000 \
  -e VALID_VIRTUAL_KEYS=sk-my-client-key \
  -e SHIELD_ENCRYPTION_KEY \
  -e OPENAI_API_KEY \
  -e ANTHROPIC_API_KEY \
  ghcr.io/ninadphalak/llm-shield-proxy:latest
```

Erzeugen Sie den Schlüssel einmal und behalten Sie ihn: Mit demselben Schlüssel bekommt ein Wert nach dem nächsten
Start denselben Ersatzwert, und offene Chats laufen weiter wie zuvor. Ohne Schlüssel entstehen bei jedem Start
andere Ersatzwerte: Der Prompt-Cache des Anbieters beginnt von vorn, und die neueren Claude-Modelle lehnen ihr
eigenes früheres Nachdenken ab.

Ein Anbieterschlüssel reicht, denn `-e NAME` übergibt nichts, wenn die Variable nicht gesetzt ist:

- Nur mit einem Anthropic-Schlüssel erhält eine Anfrage an OpenAI HTTP 400 `provider_key_missing`. Die Meldung
  nennt den Schlüssel, den Sie setzen müssen.
- Nur mit einem OpenAI-Schlüssel erhält eine Claude-Anfrage HTTP 400 mit einer Meldung, dass Sie `ANTHROPIC_API_KEY`
  setzen müssen. Gesendet wird nichts.

Gemini funktioniert genauso: Ergänzen Sie `-e GEMINI_API_KEY` und verwenden Sie Googles eigenes SDK. Azure OpenAI,
OpenRouter, Groq und Gateways im Unternehmen werden nicht über den Pfad gewählt. Sie brauchen
[einen Namen oder eine Adresse](deployment.md#a-local-model-or-another-provider-next-to-the-cloud-ones).

### OpenAI {#openai}

```python
from openai import OpenAI

client = OpenAI(api_key="sk-my-client-key", base_url="http://localhost:8000/v1")
reply = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Email the refund to sarah@example.com"}],
)
print(reply.choices[0].message.content)
```

### Anthropic {#anthropic}

Derselbe Container:

```python
from anthropic import Anthropic

client = Anthropic(api_key="sk-my-client-key", base_url="http://localhost:8000")
reply = client.messages.create(
    model="claude-sonnet-5-6",
    max_tokens=1024,
    messages=[{"role": "user", "content": "Email the refund to sarah@example.com"}],
)
print("".join(block.text for block in reply.content if block.type == "text"))
```

### Ohne Docker {#without-docker}

Mit Python 3.11 oder neuer, nach `pip install llm-shield-proxy`. Setzen Sie für Anthropic zusätzlich
`ANTHROPIC_API_KEY`, oder setzen Sie ihn anstelle von `OPENAI_API_KEY`. Setzen Sie `UPSTREAM_BASE_URL` nicht: Damit
geht jede Anfrage an eine einzige Adresse.

<Tabs groupId="shell">
<TabItem value="bash" label="bash">

```bash
export VALID_VIRTUAL_KEYS=sk-my-client-key
export SHIELD_ENCRYPTION_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")   # once; then keep it
export OPENAI_API_KEY=sk-your-openai-key
llm-shield-proxy --host 127.0.0.1 --port 8000
```

</TabItem>
<TabItem value="powershell" label="Windows PowerShell">

```powershell
$env:VALID_VIRTUAL_KEYS = "sk-my-client-key"
$env:SHIELD_ENCRYPTION_KEY = python -c "import secrets; print(secrets.token_hex(32))"   # once; then keep it
$env:OPENAI_API_KEY = "sk-your-openai-key"
llm-shield-proxy --host 127.0.0.1 --port 8000
```

</TabItem>
</Tabs>

### Prüfen, ob es funktioniert {#check-that-it-is-working}

Das Modell hat eine erfundene Adresse erhalten. Wo die Antwort sie wiederholt, hat der Proxy
`sarah@example.com` wieder eingesetzt. Ob der Austausch stattgefunden hat, sehen Sie im Protokoll des Proxys. Die
Zeile enthält den Typ und die Anzahl, nicht den Wert:

<Tabs groupId="shell">
<TabItem value="bash" label="bash">

```bash
docker logs shield 2>&1 | grep -o '"entity_breakdown": {[^}]*}'
```

</TabItem>
<TabItem value="powershell" label="Windows PowerShell">

```powershell
docker logs shield 2>$null | Select-String -Pattern '"entity_breakdown": \{[^}]*\}' | ForEach-Object { $_.Matches.Value }
```

</TabItem>
</Tabs>

```
"entity_breakdown": {"EMAIL": 1}
```

Mit pip steht dieselbe Zeile in der Terminalausgabe des Proxys. Ist die Antwort ein Fehler, sagt die Meldung,
welcher Schlüssel falsch ist:

| Die Meldung beginnt mit | Bedeutung |
|---|---|
| `Invalid Proxy API Key` | Der Schlüssel, den Ihr Client gesendet hat, steht nicht in `VALID_VIRTUAL_KEYS`. |
| `Upstream provider API Key is missing` | HTTP 400, bis 1.15.0 HTTP 500. In der Shell, die den Proxy gestartet hat, war der Anbieterschlüssel nicht gesetzt. |
| `/v1/messages is a path of Anthropic` (oder ein anderer Pfad und Anbieter) | HTTP 400. Der Proxy hat keinen Schlüssel für diesen Anbieter. Setzen Sie den genannten Schlüssel und starten Sie den Proxy neu. |
| `Upstream provider answered HTTP 401` | Der Anbieter hat den Anbieterschlüssel abgelehnt. |

Einem anderen Anbieter mit OpenAI-kompatibler API geben Sie
[einen Namen in `EXTRA_PROVIDERS`](deployment.md#a-local-model-or-another-provider-next-to-the-cloud-ones). Oder Sie
setzen `UPSTREAM_BASE_URL` und `UPSTREAM_API_KEY`, damit jede Anfrage dorthin geht.

### Ein eigener Modellserver (Ollama, vLLM, LM Studio) {#a-model-server-of-your-own-ollama-vllm-lm-studio}

Ihr Client sendet wie bei jedem Anbieter einen Schlüssel aus `VALID_VIRTUAL_KEYS`. Der Proxy gibt ihn nicht weiter.
Verlangt der Modellserver keinen Schlüssel, brauchen Sie auch hier keinen. Es gibt zwei Wege. Beide brauchen Version
1.16.0 oder neuer.

**Neben Ihren Cloud-Anbietern.** Geben Sie dem Server einen Namen in
[`EXTRA_PROVIDERS`](deployment.md#a-local-model-or-another-provider-next-to-the-cloud-ones) und richten Sie den Client
auf `http://127.0.0.1:8000/ollama/v1`:

```bash
export VALID_VIRTUAL_KEYS=sk-my-client-key
export EXTRA_PROVIDERS="ollama=http://localhost:11434"
llm-shield-proxy --host 127.0.0.1 --port 8000
```

Ist zusätzlich `OPENAI_API_KEY` oder `ANTHROPIC_API_KEY` gesetzt, bedient derselbe Proxy auch diese Anbieter.

**Als einziger Anbieter.** Setzen Sie `UPSTREAM_BASE_URL` auf eine lokale Adresse und richten Sie den Client auf
`http://127.0.0.1:8000/v1`:

```bash
export VALID_VIRTUAL_KEYS=sk-my-client-key
export UPSTREAM_BASE_URL=http://localhost:11434
llm-shield-proxy --host 127.0.0.1 --port 8000
```

Eine lokale Adresse ist `localhost`, `host.docker.internal`, eine Loopback- oder private IP-Adresse oder ein Name
ohne Punkt, etwa der Compose-Dienst `ollama`. Jede andere Adresse braucht `UPSTREAM_API_KEY` oder einen Namen in
`EXTRA_PROVIDERS`.

Schreiben Sie in der Windows PowerShell `$env:UPSTREAM_BASE_URL = "http://localhost:11434"`, und die anderen
entsprechend. Bis 1.15.0 gibt es nur den zweiten Weg, und er braucht zusätzlich `UPSTREAM_API_KEY=unused`.

Wir haben Ollama 0.40.26 mit dem Modell `qwen2.5:0.5b` einmal von Hand unter Windows ausgeführt, mit dem Proxy auf
demselben Rechner und in Docker Desktop. Andere OpenAI-kompatible Server wie vLLM und LM Studio wurden nur mit einem
Ersatz getestet.

Läuft der Proxy in Docker, ist `localhost` der Container selbst. Die Anfrage erhält dann HTTP 503,
`Could not connect to the upstream provider`. Verwenden Sie `host.docker.internal` für Ihren Rechner:

```bash
docker run -d --name shield -p 127.0.0.1:8000:8000 \
  --add-host=host.docker.internal:host-gateway \
  -e VALID_VIRTUAL_KEYS=sk-my-client-key \
  -e UPSTREAM_BASE_URL=http://host.docker.internal:11434 \
  ghcr.io/ninadphalak/llm-shield-proxy:latest
```

Mit einem benannten Anbieter schreiben Sie `-e EXTRA_PROVIDERS=ollama=http://host.docker.internal:11434` anstelle der
Zeile mit `UPSTREAM_BASE_URL`. Um eine private Adresse zu erreichen, die in einer der beiden Einstellungen steht, ist
keine weitere Einstellung nötig.

Unter Linux funktioniert der Name nur mit `--add-host`. Ein Modellserver, der nur auf `127.0.0.1` lauscht, ist auch
damit nicht erreichbar. Lassen Sie den Modellserver auf einer Adresse lauschen, die der Container erreicht (nicht in
Netzen, denen Sie nicht vertrauen), oder geben Sie dem Proxy das Netzwerk des Hosts:

```bash
docker run -d --name shield --network host \
  -e HOST=127.0.0.1 \
  -e VALID_VIRTUAL_KEYS=sk-my-client-key \
  -e UPSTREAM_BASE_URL=http://127.0.0.1:11434 \
  ghcr.io/ninadphalak/llm-shield-proxy:latest
```

Ist dort, wo der Proxy läuft, `HTTP_PROXY` gesetzt, tragen Sie `localhost` oder den Hostnamen des Modellservers in
`NO_PROXY` ein. Sonst gehen die Anfragen an Ihren Modellserver zu diesem HTTP-Proxy.

### Anfragen, die der Proxy nicht verarbeitet {#requests-the-proxy-does-not-handle}

Datei-Uploads, Audiotranskription, Bildbearbeitung und Realtime-Sitzungen laufen nicht über den Proxy. Lesen Sie,
[was Sie stattdessen tun können](limitations.md#requests-it-does-not-handle).

Eine Anwendung oder ein Job soll andere Regeln für das Ersetzen bekommen? Siehe
[Kann ich eine Anfrage ausnehmen?](policies.md#can-i-exclude-a-request)

### Personenbezogene Daten, die das Modell selbst schreibt {#personal-data-the-model-writes-itself}

Der Proxy setzt die Werte wieder ein, die in Ihrer Anfrage standen. Personenbezogene Daten, die das Modell von sich
aus schreibt, ersetzt er nur, wenn Sie `ENABLE_RESPONSE_PII_REDACTION=true` setzen. Siehe
[Deployment](deployment.md).

### Wenn Ihr System-Prompt Kontaktdaten enthält {#if-your-system-prompt-holds-contact-details}

Ein Wert in Ihrem **System-Prompt** kommt nicht zurück. Steht im Prompt eines Support-Bots „write to help@acme.com“,
nennt er dem Kunden eine erfundene Adresse oder Telefonnummer, die echt aussieht. Eine erfundene E-Mail-Adresse
verwendet eine reservierte Domain wie `example.com`, daher erreicht eine E-Mail dorthin niemanden. Eine erfundene
Telefonnummer kann es wirklich geben. Enthält Ihr Prompt Kontaktdaten, wählen Sie eine der beiden Möglichkeiten:

- Tragen Sie Ihre eigenen Kontaktdaten ein, damit sie nie ersetzt werden:
  `REDACTION_ALLOW_VALUES="help@acme.com,415-555-2671,(415) 555-2671"`. Das ist die einfache Lösung. Schreiben Sie
  jeden Wert genau so, wie er im Prompt steht: Eine Telefonnummer in anderer Schreibweise ist ein anderer Wert.
  Tragen Sie also jede Schreibweise ein, die der Prompt verwendet. Der Anbieter sieht diese Werte dann.
- Setzen Sie `SYSTEM_PROMPT_VALUES=restore`, wenn der Prompt nur Daten Ihres eigenen Unternehmens enthält. Der
  Anbieter sieht Ersatzwerte, die Antwort enthält die echten. Verwenden Sie das nicht, wenn der Prompt Daten anderer
  Personen enthält, etwa Dokumente aus einer Suche, oder einen Schlüssel oder ein Passwort: Der Endnutzer kann sich
  jeden Wert ausgeben lassen, der im System-Prompt steht.

Mehr dazu:
[Werte eines System-Prompts](features/data-protection-pii-redaction/request-field-coverage.md#values-of-a-system-prompt).

Hat es beim ersten Mal geklappt? Wenn nicht,
[sagen Sie mir, was gefehlt hat](https://github.com/ninadphalak/LLM-Shield-Proxy/issues/new?template=first-run-feedback.yml).

## In einer Minute ausprobieren, ohne API-Schlüssel {#see-it-work-in-one-minute-with-no-api-key}

Installieren Sie das Paket in einer virtuellen Umgebung und starten Sie die Demo. Zum Deinstallieren löschen Sie die
virtuelle Umgebung: Damit sind der Proxy und alle mitinstallierten Pakete entfernt.

<Tabs groupId="shell">
<TabItem value="bash" label="bash">

```bash
python -m venv shield-venv
. shield-venv/bin/activate
pip install llm-shield-proxy
llm-shield-proxy demo
```

</TabItem>
<TabItem value="powershell" label="Windows PowerShell">

```powershell
python -m venv shield-venv
.\shield-venv\Scripts\pip install llm-shield-proxy
.\shield-venv\Scripts\llm-shield-proxy demo
```

</TabItem>
</Tabs>

Die Demo startet den Proxy mit den Standardeinstellungen und einen Ersatz für den Modellanbieter auf Ihrem Rechner.
Sie schickt eine Chat-Anfrage durch den Proxy und zeigt, was Ihre Anwendung gesendet hat, was der Anbieter erhalten
hat und was bei Ihrer Anwendung angekommen ist:

```
Your app sent:
  Please reply to jane.doe@example.com or call +1 415 555 0123. My card is 4111 1111 1111 1111 and the deploy key is AKIAIOSF...

The provider received:
  Please reply to amaxwell@example.net or call +7 558 890 4669. My card is 4638318129241111 and the deploy key is AKIAZS4J...

Your app got back:
  The provider read: Please reply to jane.doe@example.com or call +1 415 555 0123. My card is 4111 1111 1111 1111 and the deploy key is AKIAIOSF...
```

Die erfundenen Werte sind bei jedem Lauf andere, und die Schlüssel sind auf dieser Seite gekürzt. Unter den drei
Blöcken stehen jeder ersetzte Typ, die Zeit, die der Proxy gebraucht hat (der Median aus 5 Anfragen auf Ihrem
Rechner), und der Hinweis, dass Namen von Personen mit den Standardeinstellungen nicht erkannt werden. Ihren eigenen
Text testen Sie mit `llm-shield-proxy demo --text "..."`, eine gestreamte Antwort mit `--stream`, und eine
JSON-Ausgabe erhalten Sie mit `--json`. Der Exit-Status 0 bedeutet, dass jeder Wert des Beispiels vor dem Anbieter
ersetzt und für Ihre Anwendung wieder eingesetzt wurde. Mit `--text` gilt das nur für die Werte, die die
Standardeinstellungen gefunden haben. Die Demo braucht llm-shield-proxy 1.9.0 oder neuer. Alle Befehle stehen auf der
Seite [Kommandozeile](cli.md).

## Auf Datenlecks prüfen, ohne API-Schlüssel {#run-a-leak-check-with-no-api-key}

Beide Wege starten den Proxy und führen eine Leckprüfung durch ihn aus. Die Prüfung sendet synthetische
E-Mail-Adressen, Kartennummern, US-Sozialversicherungsnummern und API-Schlüssel. Sie spielt selbst den
Modellanbieter und sieht deshalb genau, was der Proxy weitergeleitet hat. Ein echtes Modell wird nicht aufgerufen.

### Mit Docker {#with-docker}

Entfernen Sie zuerst den Container eines früheren Laufs: `docker rm -f shield`.

```bash
docker run -d --name shield -p 127.0.0.1:8000:8000 \
  -e VALID_VIRTUAL_KEYS=sk-shield-demo \
  -e UPSTREAM_BASE_URL=http://127.0.0.1:8765 \
  -e UPSTREAM_API_KEY=unused \
  ghcr.io/ninadphalak/llm-shield-proxy:latest

docker exec shield pii-leak-benchmark selfcheck --wait 60 \
  --target-base-url http://127.0.0.1:8000/v1 --target-api-key sk-shield-demo
```

Das Image enthält die Prüfung bereits, Sie müssen also nichts weiter installieren. Mit `--wait 60` wartet die Prüfung
bis zu 60 Sekunden, bis der Proxy antwortet. Startet der Proxy nicht, endet die Prüfung mit einer Zeile und dem
Exit-Status 2. Den Grund nennt das Protokoll des Proxys. `--wait` braucht pii-leak-benchmark 0.8.0 oder neuer.

### Mit pip {#with-pip}

Führen Sie dies in einem neuen, leeren Ordner außerhalb Ihres Projekts aus: Der Test-Proxy liest eine `.env` in seinem
Ordner oder darüber. Die ersten drei Einstellungen halten Testeinträge aus einem echten Audit-Protokoll und einem
Telemetrie-Kollektor heraus.

```bash
pip install llm-shield-proxy

AUDIT_DURABILITY=best_effort AUDIT_DURABLE_PATH= TELEMETRY_ENABLED=false \
  UPSTREAM_BASE_URL=http://127.0.0.1:8765 UPSTREAM_API_KEY=unused VALID_VIRTUAL_KEYS=sk-demo llm-shield-proxy --host 127.0.0.1 --port 4000 &

pii-leak-benchmark selfcheck --wait 60 --target-base-url http://127.0.0.1:4000/v1 --target-api-key sk-demo
```

Dafür ist Python 3.11 oder neuer nötig. Für die Windows PowerShell gibt es eine
[PowerShell-Fassung](conformance/ci.mdx).

### Was Sie sehen sollten {#what-you-should-see}

```
  CLEAN

  No fixture value reached the upstream; required restore checks passed.
```

Danach nennt der Bericht die geprüften Datentypen und das, was nicht geprüft wurde. `NOT MEASURED` bedeutet, dass vom
Proxy nichts bei der Prüfung angekommen ist: Stellen Sie sicher, dass der Proxy noch läuft, und führen Sie den letzten
Befehl erneut aus. Beenden Sie den Versuch mit `docker rm -f shield`, bei pip mit `kill %1`.

## Wie die Teile zusammenpassen {#how-the-pieces-fit}

| | Was es ist | Wer es verwendet | Vergleich |
| :--- | :--- | :--- | :--- |
| [Die Spezifikation](conformance/specification-v1.md) | Ein schriftliches Regelwerk mit JSON-Schemas für die Berichte. Kein ausführbarer Code. | Wer festlegt, was beim Ersetzen in gestreamten Antworten „sicher“ heißt | Die Sicherheitsnorm |
| [`pii-leak-benchmark`](conformance/index.md) | Ein Prüfer von außen. Er spricht über HTTP mit einem laufenden Gateway, spielt den Client und den Modellanbieter und bewertet, was durchgekommen ist. | Prüfer, Forschende und Teams, die ihr eigenes Gateway prüfen | Das Crashtest-Labor |
| [`chunk-invariance`](chunk-invariance.md) | Eine Testbibliothek für die eigene Testsuite: Die Ausgabe darf nicht davon abhängen, wie der Stream zerteilt ist | Entwickler von Streaming-Filtern | Das Messgerät am Fließband |
| LLM-Shield-Proxy | Ein funktionierendes Datenschutz-Gateway | Wer einen Filter braucht oder ein Gateway zum Vergleichen | Ein Auto, das nach der Norm gebaut ist |

Der Proxy durchläuft dasselbe Labor wie jedes andere Gateway. `pip install pii-leak-benchmark` und
`pip install chunk-invariance` lassen sich jeweils einzeln installieren, ohne den Proxy.
`pip install llm-shield-proxy` installiert auch `pii-leak-benchmark`.

## Nächste Schritte {#next-steps}

| Sie möchten | Lesen Sie (auf Englisch) |
| :--- | :--- |
| den Proxy in Docker oder Kubernetes betreiben | [Deployment](deployment.md) |
| sehen, welche Datentypen er findet | [Unterstützte Typen](features/data-protection-pii-redaction/supported-pii-types.md) |
| den Aufbau verstehen | [Architektur](architecture.md) |
| sehen, was getestet wird und wie | [Was getestet wird](what-is-tested.md) |
| wissen, was er nicht leistet | [Grenzen](limitations.md) |
| ihn mit LiteLLM verwenden | [Betrieb hinter LiteLLM](features/litellm-integration.md) |
| ihn mit Open WebUI, LangChain oder LlamaIndex verwenden | [Integrationen](integrations.md) |
| ihn vor einen Coding-Agenten schalten: Claude Code, Codex CLI, Aider, Continue oder Cline | [Coding-Agenten](coding-agents.md) |
| ihn selbst prüfen | [Leak-Benchmark](conformance/index.md) |
| eine Anleitung lesen, die das Produkt nicht voraussetzt | [Artikel](/articles) |

</div>
