# Run it on one machine

Use one Docker container if the project already uses Docker. Otherwise use pip.

Pin a version. The newest one is on the
[releases page](https://github.com/ninadphalak/LLM-Shield-Proxy/releases); proxy releases have tags
like `vX.Y.Z`. Replace `X.Y.Z` below.

The examples are for OpenAI. For Anthropic or Gemini, use `ANTHROPIC_API_KEY` or `GEMINI_API_KEY`, also
next to the OpenAI key, and set no address (1.16.0 or later). For another provider see [choose-settings.md](choose-settings.md#provider).

## Keys

The person sets both keys in the shell that starts the proxy, or lets their secret store do it. You do
not handle the values. With the LiteLLM guardrail, leave the provider key out: LiteLLM keeps it.

```bash
export VALID_VIRTUAL_KEYS=<client key>
export OPENAI_API_KEY=<provider key>
```

In Windows PowerShell: `$env:VALID_VIRTUAL_KEYS = "<client key>"`, and the same for the other one.

If the provider key stands only in a file that now gets the client key, such as the application's `.env`,
the person first saves it in their secret store. The proxy needs it at each start, and so does undoing the
set-up. The person makes the change in the `.env`.

Your own shell may not have these variables. If so, ask the person to run the start command too.

## One Docker container

`-e NAME` with no value hands the container the variable that is already in the shell.

```bash
docker run -d --name shield -p 127.0.0.1:8000:8000 \
  -e VALID_VIRTUAL_KEYS \
  -e OPENAI_API_KEY \
  ghcr.io/ninadphalak/llm-shield-proxy:vX.Y.Z
```

- Add one `-e NAME=value` for each other setting of the plan.
- Keep `127.0.0.1:` in front of the port. Without it, other machines can reach the proxy.
- On Windows PowerShell, write the command on one line without the `\`.
- Log: `docker logs shield`. Stop and remove: `docker rm -f shield`.

To upgrade, pull the new tag, remove the container and run the command again with that tag.

## pip

Needs Python 3.11 or later. Use a virtual environment of its own, so the proxy's packages do not mix
with the application's.

```bash
python -m venv shield-venv
. shield-venv/bin/activate
pip install "llm-shield-proxy==X.Y.Z"
llm-shield-proxy --host 127.0.0.1 --port 8000
```

In Windows PowerShell, use `.\shield-venv\Scripts\pip` and `.\shield-venv\Scripts\llm-shield-proxy`.

- Always pass `--host 127.0.0.1`. The default is `0.0.0.0`, which other machines can reach.
- Start it from a folder of its own, not from the application's folder. The proxy reads a `.env` and a
  `config.yaml` in the folder it starts in, and can read a `.env` from a folder above. An empty `.env`
  in its own folder keeps the others out. See
  [settings files](https://llmshieldproxy.com/docs/deployment#settings-files).
- To keep it running, use what the machine already uses to run services.

To upgrade, install the new version in the same environment and restart.

## If other machines must reach it

Tell the person that requests would cross the network unencrypted without TLS. Set up TLS first:
[https.md](https.md). Then publish
the port with `-p 8000:8000`, or start with `--host 0.0.0.0`. Use a random client key, never an example
from a document.

## After the start

The log has a start-up summary. Check these lines:

- `Forwarding to:` is the provider the person chose.
- `Client keys accepted:` is 1 or more.
- `Provider key set:` is `yes`. With the LiteLLM guardrail and no provider key on the proxy it is `no`, and that is right.
- `Profile:` names the profile the person chose. If the line is not there, the version is older than
  1.16.0 and no profile is active. If replies are to be scanned, the line also holds
  `ENABLE_RESPONSE_PII_REDACTION=true`. An older version prints nothing about it. There, check that the setting
  is in the start command, the Compose file or the values file.
- `Failure mode:` is `FAIL_CLOSED`, unless the person chose `permissive`.

The summary never shows a key. Then do parts 1 to 3 of [check-it-works.md](check-it-works.md). When they pass,
go on with [wire-clients.md](wire-clients.md).
