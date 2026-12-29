import pytest
from dify_plugin.entities.model.message import PromptMessageTool, UserPromptMessage
from dify_plugin.errors.model import CredentialsValidateFailedError, InvokeError

from models.llm.llm import LLMShieldProxyLargeLanguageModel, endpoint_url
from tests.conftest import REPLY

TOOL = PromptMessageTool(
    name="send_mail",
    description="Send a mail",
    parameters={"type": "object", "properties": {"to": {"type": "string"}}},
)


@pytest.fixture
def llm():
    return LLMShieldProxyLargeLanguageModel([])


def creds(shield, **more):
    return {
        "proxy_url": shield.url,
        "api_key": "sk-client",
        "function_calling_type": "tool_call",
    } | more


def ask(llm, credentials, model="gpt-4o-mini", stream=True, tools=None, **parameters):
    result = llm._invoke(
        model=model,
        credentials=credentials,
        prompt_messages=[UserPromptMessage(content="Write to sarah@example.com")],
        model_parameters=parameters,
        tools=tools,
        stream=stream,
        user="end-user-1",
    )
    return list(result) if stream else result


@pytest.mark.parametrize(
    ("url", "name", "expected"),
    [
        ("http://shield:8000", "", "http://shield:8000/v1"),
        ("http://shield:8000/", None, "http://shield:8000/v1"),
        (" http://shield:8000/v1/ ", "", "http://shield:8000/v1"),
        ("https://example.com/shield", "ollama", "https://example.com/shield/ollama/v1"),
    ],
)
def test_address(url, name, expected):
    assert endpoint_url({"proxy_url": url, "provider_name": name}) == expected


@pytest.mark.parametrize(
    ("url", "name"),
    [
        ("shield:8000", ""),
        ("", ""),
        ("http://user:pass@shield:8000", ""),
        ("http://shield:8000?key=1", ""),
        ("http://shield:8000", "../admin"),
        ("http://shield:8000", "Ollama"),
    ],
)
def test_a_bad_address_is_refused(llm, url, name):
    credentials = {"proxy_url": url, "provider_name": name}
    with pytest.raises(CredentialsValidateFailedError):
        llm.validate_credentials("gpt-4o-mini", credentials)
    with pytest.raises(InvokeError):
        ask(llm, credentials)


def test_saving_a_model_checks_the_proxy_then_sends_a_test_message(llm, shield):
    llm.validate_credentials("gpt-4o-mini", creds(shield, provider_name="ollama"))
    health, chat = shield.requests
    assert health[1] == "/healthz"
    assert "Authorization" not in health[2]
    assert chat[1] == "/ollama/v1/chat/completions"
    assert chat[2]["Authorization"] == "Bearer sk-client"


@pytest.mark.parametrize(
    "health", [(200, {"status": "ok"}), (404, {"error": "no"}), (200, b"<html>")]
)
def test_an_address_that_is_not_the_proxy_is_refused(llm, shield, health):
    shield.health = health
    with pytest.raises(CredentialsValidateFailedError, match="is not LLM-Shield-Proxy"):
        llm.validate_credentials("gpt-4o-mini", creds(shield))
    assert not shield.posts


def test_a_proxy_that_does_not_answer(llm):
    with pytest.raises(CredentialsValidateFailedError, match="No answer from"):
        llm.validate_credentials("gpt-4o-mini", {"proxy_url": "http://127.0.0.1:9"})


@pytest.mark.parametrize(
    ("chat", "text"),
    [
        ((401, {"error": {"message": "bad key"}}), "VALID_VIRTUAL_KEYS"),
        ((400, {"error": {"code": "provider_key_missing"}}), "provider_key_missing"),
        ((200, {"hello": "world"}), "not a chat completion"),
        ((200, []), "not a chat completion"),
    ],
)
def test_a_failed_test_message_says_why(llm, shield, chat, text):
    shield.chat = chat
    with pytest.raises(CredentialsValidateFailedError, match=text) as error:
        llm.validate_credentials("gpt-4o-mini", creds(shield))
    assert "sk-client" not in str(error.value)


def test_streamed_reply(llm, shield):
    chunks = ask(llm, creds(shield))
    assert "".join(c.delta.message.content for c in chunks) == REPLY
    assert chunks[-1].delta.usage.prompt_tokens == 41
    _, path, headers, body = shield.posts[0]
    assert path == "/v1/chat/completions"
    assert headers["Authorization"] == "Bearer sk-client"
    assert "user" not in body


def test_whole_reply(llm, shield):
    result = ask(llm, creds(shield), stream=False)
    assert result.message.content == REPLY
    assert "stream_options" not in shield.posts[0][3]


@pytest.mark.parametrize("stream", [True, False])
def test_tool_call(llm, shield, stream):
    result = ask(llm, creds(shield), stream=stream, tools=[TOOL])
    if stream:
        calls = [call for chunk in result for call in chunk.delta.message.tool_calls]
    else:
        calls = result.message.tool_calls
    assert [c.function.arguments for c in calls] == ['{"to": "sarah@example.com"}']


def test_error_of_the_proxy_reaches_the_user(llm, shield):
    shield.chat = (413, {"error": {"code": "vault_entry_limit_exceeded"}})
    with pytest.raises(InvokeError, match="vault_entry_limit_exceeded"):
        ask(llm, creds(shield))


def test_stand_in_style_header(llm, shield):
    ask(llm, creds(shield))
    ask(llm, creds(shield, masking_mode="proxy_default"))
    ask(llm, creds(shield, masking_mode="STRUCTURAL_TAG"))
    sent = [{k.lower(): v for k, v in post[2].items()} for post in shield.posts]
    assert [h.get("x-shield-masking-mode") for h in sent] == [None, None, "STRUCTURAL_TAG"]
    with pytest.raises(InvokeError):
        ask(llm, creds(shield, masking_mode="OFF"))


@pytest.mark.parametrize(
    ("model", "choice", "field"),
    [
        ("gpt-4o-mini", "auto", "max_tokens"),
        ("gpt-5-mini", "auto", "max_completion_tokens"),
        ("openai/o3", None, "max_completion_tokens"),
        ("gpt-5-mini", "max_tokens", "max_tokens"),
        ("my-model", "max_completion_tokens", "max_completion_tokens"),
    ],
)
def test_token_limit_field(llm, shield, model, choice, field):
    credentials = creds(shield, token_param_name=choice)
    llm.validate_credentials(model, credentials)
    ask(llm, credentials, model=model, max_tokens=99)
    test_message, chat = (post[3] for post in shield.posts)
    limits = {"max_tokens", "max_completion_tokens"}
    assert limits & test_message.keys() == {field}
    assert limits & chat.keys() == {field}
    assert chat[field] == 99


def test_model_schema(llm):
    schema = llm.get_customizable_model_schema(
        "gpt-4o-mini", {"context_size": "128000", "function_calling_type": "tool_call"}
    )
    features = {feature.value for feature in schema.features}
    assert {"multi-tool-call", "stream-tool-call"} <= features
    assert "vision" not in features
