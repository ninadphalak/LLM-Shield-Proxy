# LLM Shield Proxy for Open WebUI

**Start here: you may not need this function.** The simplest and most complete set-up is to make
[LLM Shield Proxy](https://llmshieldproxy.com) your OpenAI connection in Open WebUI. Set the connection's URL to the
proxy's address with `/v1`. Then every call on that connection goes through the proxy: chats, titles, tags, follow-up
questions and saved memories. The [Open WebUI guide](https://llmshieldproxy.com/docs/guides/open-webui/) has the steps.

This filter is for people who must keep the connections they have. Open WebUI sends some text to the model without
running any filter on it. **Step 4 below is needed**: it closes that path for titles, tags and follow-up questions.
The text that still goes out unfiltered is listed under Limits.

What it does: it replaces personal data in a chat with made-up values before the request goes to the model, and puts
the real values back in the reply, also while the reply streams. You write `Write to jane.doe@example.com`. The
provider receives `Write to mmoody@example.net`. You read a reply about `jane.doe@example.com`.

## Set-up (all steps are needed)

1. Start the proxy on a Docker network that Open WebUI is also on. Replace the key with one of your own.

   ```bash
   docker network create shield-net
   docker network connect shield-net open-webui
   docker run -d --name shield --network shield-net \
     -e VALID_VIRTUAL_KEYS=sk-shield-change-me ghcr.io/ninadphalak/llm-shield-proxy:v1.16.0
   ```

   `open-webui` is the name of your Open WebUI container.
2. Add this function to Open WebUI, under **Admin Panel**, **Functions**, and turn it on. You can add it from its page in
   [Open WebUI's community catalogue](https://openwebui.com/posts/c04f987a-d0d7-4a84-a678-b175f4306962) with **Get function**, or paste
   the file, whichever you prefer. Then turn on **Global**. Without it, the filter runs only on models that select it.
3. Open the function's Valves. Set `proxy_url` to `http://shield:8000`, without `/v1`. Set `api_key` to the key from
   step 1.
4. Open **Settings > System Model** and turn off **Title Generation**, **Follow Up Generation** and
   **Tags Generation**. Leave **Autocomplete Generation** off. While one of them is on, it sends the real chat text to
   the model, even for a message that the filter blocked. You can leave them on if your system model runs on your own
   machine.
5. Send `Write to jane.doe@example.com`. Then run `docker logs shield | grep guard/redact`. If it prints a line, the
   filter is on.

Tested on Open WebUI 0.14.3.

## What it covers

- The text of all messages, tool calls and tool results, and the text of attached files that Open WebUI adds to the
  request.
- OpenAI-compatible connections, with Chat Completions and with the Responses API.
- **Saved memories.** Open WebUI adds them to a chat after the filters have run. This filter turns that automatic step
  off, and with it the background review that looks for new memories. The model can still read memories with its memory
  tools, and what they return is covered. This relies on how Open WebUI works inside, so check it again after an Open
  WebUI update: save a memory that holds an email address, start a new chat, and look at what the model was sent.

## Limits

**What the model provider can still see**

- Calls from programs to Open WebUI's `/openai/chat/completions` and `/api/v1/messages`. The filter runs on Open WebUI's
  chat route and does not cover these two addresses. With the proxy set as the connection's URL, they are covered.
- Values the proxy does not detect. Its settings decide what is replaced. Names of people are not detected by default.
  Text inside images and audio is not read.
- Text that Open WebUI adds after the filters or sends without them: the system prompt of a workspace model, the text
  of skills, the names of attached knowledge, the chat text used for context compaction, and merged replies. When you
  merge the answers of several models, your question and those answers go out as they are.

**What tools and searches see**

- With native function calling, the default, tools get the real values. That includes web search: a search for an
  email address sends the real address to the search engine.
- With legacy function calling, tools and web searches get the made-up values. A mail tool would write to a made-up
  address. Use native function calling for tools that act on such values.

**What can come back as a made-up value**

- Replies to programs that call Open WebUI's API without streaming. With streaming they get the real values.
- An email address right behind a written `\n` or `\t`, for example in pasted code or a log line. A text that is JSON
  from start to end is handled.
- The rest of a reply when the proxy stops in the middle of it. The chat then says so.
- In the chat, a reply that is not streamed shows the made-up values for a moment before they are replaced.

**Pasted JSON.** A text that is JSON from start to end can be written out again before the model sees it, for example
without its indentation or with a number in a shorter form.

**Cost per message.** Two calls to the proxy before the model is asked, and one or two more when earlier text holds
replaced values. When something was replaced, each streamed chunk adds one call.

## Settings

| Valve | Default | Meaning |
|---|---|---|
| `proxy_url` | `http://host.docker.internal:8000` | The proxy's root address, as Open WebUI sees it |
| `api_key` | empty | One of the proxy's `VALID_VIRTUAL_KEYS` |
| `when_unreachable` | `block` | `block` stops the message and says why. `send unprotected` sends the real values and says so in the chat |
| `timeout_seconds` | 10 | Longest wait for one call to the proxy |
| `warn_about_background_tasks` | on | Tells administrators in the chat while a setting of step 4 is on |
| `priority` | 1000 | Keep this filter last, so that it also sees text that other filters add |

If the proxy answers but refuses a message, for example because of a wrong key, the message is always blocked.

LLM Shield Proxy also ships as the built-in `llm_shield_proxy` guardrail in LiteLLM, since version 1.106.0.

https://github.com/ninadphalak/LLM-Shield-Proxy/tree/main/examples/integrations/openwebui/filter
