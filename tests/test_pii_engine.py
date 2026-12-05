"""Unit tests for 3-Tier PII & Secret Detection Engine."""

import base64
import json
import os
import tempfile
import time

import pytest
import yaml

from llm_shield_proxy.core.config import request_policy_ctx, settings
from llm_shield_proxy.engines.pii_engine import PIIEngine, UnmappedBlobError, calculate_shannon_entropy
from llm_shield_proxy.engines.vault import Vault


def test_shannon_entropy_calculation():
    """Validates mathematical computation of Shannon entropy."""
    # Low entropy (repetitive characters)
    low_entropy = calculate_shannon_entropy("aaaaaaaaaaaaaaaa")
    assert low_entropy == 0.0

    # High entropy (random alphanumeric secret key)
    high_entropy_key = "aB3$9zK!7wQ#2mP*5xL@"
    entropy_val = calculate_shannon_entropy(high_entropy_key)
    assert entropy_val >= 4.0


def test_pii_custom_regex_byor():
    """Tests Tier 1.5 BYOR custom regex injection from YAML config."""
    custom_yaml = {
        "custom_patterns": [
            {
                "name": "INTERNAL_EMPLOYEE_ID",
                "pattern": r"(?i)EMP-[A-Z]{3}-\d{5}",
                "description": "Matches internal Acme Corp employee IDs",
            }
        ]
    }

    with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".yaml") as tmp:
        yaml.dump(custom_yaml, tmp)
        tmp_path = tmp.name

    try:
        # Override settings for the duration of the test
        original_path = settings.CUSTOM_REGEX_PATH
        settings.CUSTOM_REGEX_PATH = tmp_path

        # Initialize engine (should load custom regex from tmp_path)
        engine = PIIEngine(enable_tier2=False, enable_tier3=False)
        vault = Vault(synthetic=False)

        sample_text = "The new sysadmin is EMP-ABC-12345."
        redacted = engine.redact_text(sample_text, vault)

        # Assuming google-re2 is installed or fallback re works.
        assert "[INTERNAL_EMPLOYEE_ID_1]" in redacted
        assert "EMP-ABC-12345" not in redacted
    finally:
        settings.CUSTOM_REGEX_PATH = original_path
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def test_pii_tier1_structured_redaction():
    """Tests Tier 1 DFA regex extraction for structured patterns."""
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)
    vault = Vault(synthetic=False)

    sample_text = (
        "User info: email john.doe@acme.org, SSN 123-45-6789, "
        "phone 555-123-4567, credit card 4532-1234-5678-9012, "
        "IP 192.168.1.1, API Key sk-1234567890abcdef1234567890abcdef"
    )

    redacted = engine.redact_text(sample_text, vault)

    assert "[EMAIL_1]" in redacted
    assert "[SSN_1]" in redacted
    assert "[PHONE_1]" in redacted
    assert "[CREDIT_CARD_1]" in redacted
    assert "[IP_ADDRESS_1]" in redacted
    assert "[AWS_API_KEY_1]" in redacted

    assert "john.doe@acme.org" not in redacted
    assert "123-45-6789" not in redacted

    rehydrated = vault.rehydrate(redacted)
    assert rehydrated == sample_text


def test_pii_tier1_github_pat_redaction():
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)
    vault = Vault(synthetic=False)
    secret = "ghp_abcdefghijklmnopqrstuvwxyz1234567890"
    sample_text = f"GitHub token: {secret}"

    redacted = engine.redact_text(sample_text, vault)

    assert "[GITHUB_PAT_1]" in redacted
    assert secret not in redacted
    assert vault.rehydrate(redacted) == sample_text


def test_pii_tier1_ssh_private_key_redaction():
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)
    vault = Vault(synthetic=False)
    secret = "-----BEGIN OPENSSH PRIVATE KEY-----"
    sample_text = f"Leaked key header: {secret}"

    redacted = engine.redact_text(sample_text, vault)

    assert "[SSH_PRIVATE_KEY_1]" in redacted
    assert secret not in redacted
    assert vault.rehydrate(redacted) == sample_text


def test_pii_tier1_jwt_token_redaction():
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)
    vault = Vault(synthetic=False)
    secret = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123"
    sample_text = f"JWT: {secret}"

    redacted = engine.redact_text(sample_text, vault)

    assert "[JWT_TOKEN_1]" in redacted
    assert secret not in redacted
    assert vault.rehydrate(redacted) == sample_text


def test_pii_tier1_mrn_redaction():
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)
    vault = Vault(synthetic=False)
    secret = "123-45-67A"
    sample_text = f"Medical record number: {secret}"

    redacted = engine.redact_text(sample_text, vault)

    assert "[MRN_1]" in redacted
    assert secret not in redacted
    assert vault.rehydrate(redacted) == sample_text


def test_pii_tier1_uk_nino_redaction():
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)

    for secret in ("AB123456C", "AB 12 34 56 C", "AB-12-34-56-C", "JG121212A", "PP 55 66 77 D"):
        vault = Vault(synthetic=False)
        sample_text = f"National Insurance number: {secret}"

        redacted = engine.redact_text(sample_text, vault)

        assert "[UK_NINO_1]" in redacted, secret
        assert secret not in redacted, secret
        assert vault.rehydrate(redacted) == sample_text, secret


def test_pii_tier1_uk_nino_matches_when_glued_to_non_latin_script():
    """The ASCII boundary assertions are what make this match; `\\b` would not."""
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)
    vault = Vault(synthetic=False)
    sample_text = "\u90ae\u7bb1\u662fAB123456C\u6ca1\u6709"

    redacted = engine.redact_text(sample_text, vault)

    assert "[UK_NINO_1]" in redacted
    assert "AB123456C" not in redacted
    assert vault.rehydrate(redacted) == sample_text


def test_pii_tier1_uk_nino_rejects_invalid_shapes():
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)

    rejected = (
        # The seven prefix pairs HMRC never issues.
        "GB123456C", "BG123456C", "NK123456C", "KN123456C",
        "TN123456C", "NT123456C", "ZZ123456C",
        # D, F, I, Q, U and V are not valid in either prefix position, and O is
        # not valid in the second.
        "DA123456C", "FA123456C", "IA123456C", "QA123456C",
        "UA123456C", "VA123456C", "AO123456C",
        # The suffix is only A-D.
        "AB123456E", "AB123456Z",
        # Six digits exactly.
        "AB12345C", "AB1234567C",
        # One separator, used consistently or not at all.
        "AB 12-34 56C", "AB-12 34-56 C",
        # HMRC prints a NINO in upper case; lower case here is prose.
        "ab123456c", "Ab123456C",
    )

    for candidate in rejected:
        vault = Vault(synthetic=False)
        redacted = engine.redact_text(f"value {candidate} end", vault)
        assert "UK_NINO" not in redacted, candidate


def test_pii_tier1_uk_nino_leaves_ordinary_prose_untouched():
    """A Tier 1 false positive is not free here: the proxy rewrites prompts in flight.

    A case-insensitive NINO pattern whose separators are independently optional matches
    any two-letter word followed by three 2-digit groups and a letter a-d. Twelve of the
    twenty-three most common two-letter English words are valid NINO prefixes, so that
    shape corrupts ordinary conversation rather than redacting an identifier.
    """
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)

    prose = (
        "the meeting is on 10 29 38 c and then we break",
        "as 12 34 56 a rule we redact everything",
        "at 09 08 07 a",
        "we 11 22 33 b",
        "my 44 55 66 c",
        "an 77 88 99 d",
        "or 12 34 56 a",
        "he 12 34 56 b",
        "me 12 34 56 c",
        "by 12 34 56 d",
        "be 12 34 56 a",
        "am 12 34 56 b",
        "on 12 34 56 c",
    )

    for sentence in prose:
        vault = Vault(synthetic=False)
        redacted = engine.redact_text(sentence, vault)
        # Not merely 'no UK_NINO span': the whole Tier 1 cascade must return the
        # sentence unchanged, which is the assertion this suite did not have.
        assert redacted == sentence, sentence


# Example IBANs from the SWIFT IBAN registry (not real accounts): printed and electronic forms,
# digit-only and alphanumeric national parts, the shortest (NO, 15) and a long one (MT, 31).
REGISTRY_IBANS = (
    "DE89 3704 0044 0532 0130 00",
    "DE89370400440532013000",
    "GB29 NWBK 6016 1331 9268 19",
    "FR14 2004 1010 0505 0001 3M02 606",
    "NL91 ABNA 0417 1643 00",
    "NO93 8601 1117 947",
    "MT84 MALT 0110 0001 2345 MTLC AST0 01S",
)


def test_pii_tier1_iban_redaction():
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)

    for secret in REGISTRY_IBANS:
        vault = Vault(synthetic=False)
        sample_text = f"Please pay {secret} by Friday."

        redacted = engine.redact_text(sample_text, vault)

        assert redacted == "Please pay [IBAN_1] by Friday.", secret
        assert vault.rehydrate(redacted) == sample_text, secret


def test_pii_tier1_iban_owns_the_card_shaped_run_inside_it():
    """"3704 0044 0532 0130 00" inside a German IBAN is also a card-shaped run. The IBAN
    starts first, so it must win the whole value instead of leaving "DE89" behind."""
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)
    vault = Vault(synthetic=False)

    redacted = engine.redact_text("IBAN DE89 3704 0044 0532 0130 00 end", vault)

    assert redacted == "IBAN [IBAN_1] end"


def test_pii_tier1_iban_matches_when_glued_to_non_latin_script():
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)
    vault = Vault(synthetic=False)
    sample_text = "账号DE89370400440532013000谢谢"

    redacted = engine.redact_text(sample_text, vault)

    assert "[IBAN_1]" in redacted
    assert "DE89370400440532013000" not in redacted
    assert vault.rehydrate(redacted) == sample_text


def test_pii_tier1_iban_failing_mod97_is_still_redacted():
    """MOD-97 is a confidence signal, not a gate: one mistyped digit in a real IBAN fails
    the checksum and must still never reach the upstream."""
    from llm_shield_proxy.engines.pii_engine import classify_tier1_match

    engine = PIIEngine(enable_tier2=False, enable_tier3=False)
    typo = "DE88 3704 0044 0532 0130 00"

    assert engine.redact_text(f"pay {typo} now", Vault(synthetic=False)) == "pay [IBAN_1] now"
    assert classify_tier1_match("IBAN", typo) == (True, "medium")
    assert classify_tier1_match("IBAN", "DE89 3704 0044 0532 0130 00") == (True, "high")


def test_pii_tier1_iban_rejects_invalid_shapes():
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)

    rejected = (
        "DE89 3704 0044 0532 0130 0",      # one character short for DE
        "DE89 3704 0044 0532 0130 000",    # one character long for DE
        "XX89370400440532013000",          # not a registered country code
        "DE89 3704 0044 0532 0130 0A",     # a letter where Germany allows only digits
        "DE89 37 04 00 44 05 32 01 30 00", # not the printed grouping of four
        "de89370400440532013000",          # lower case is treated as prose, as for UK_NINO
    )

    for candidate in rejected:
        redacted = engine.redact_text(f"value {candidate} end", Vault(synthetic=False))
        assert "IBAN" not in redacted, candidate


def test_pii_tier1_iban_synthetic_stand_in_is_an_iban_and_restores():
    """In synthetic mode the model should see a plausible IBAN, not a random word."""
    from llm_shield_proxy.engines.pii_engine import TIER1_PATTERNS

    engine = PIIEngine(enable_tier2=False, enable_tier3=False)
    vault = Vault(synthetic=True)
    sample_text = "Please pay DE89 3704 0044 0532 0130 00 by Friday."

    redacted = engine.redact_text(sample_text, vault)
    (stand_in,) = vault.token_to_original

    assert "DE89 3704 0044 0532 0130 00" not in redacted
    assert dict(TIER1_PATTERNS)["IBAN"].fullmatch(stand_in), stand_in
    assert vault.rehydrate(redacted) == sample_text


def test_pii_tier1_iban_leaves_ordinary_prose_untouched():
    """Many registered country codes are also English words or common abbreviations
    (NO, AT, BE, IS, IT, ME, SO, PL, GB). Uppercase plus the exact per-country length keeps
    them out of ordinary text."""
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)

    prose = (
        "NO 12 items shipped",
        "AT 2024 we met",
        "BE12 the best teams",
        "IT 2025 budget",
        "ISO 13616 IS the IBAN standard",
        "PL 2025 Q3 report: 28 pages",
        "GB 2026 sales up 22%",
        "SO 12 OF THEM LEFT EARLY",
    )

    for sentence in prose:
        assert engine.redact_text(sentence, Vault(synthetic=False)) == sentence, sentence


def test_pii_tier2_shannon_entropy_redaction():
    """Tests Tier 2 Shannon entropy detection for raw unformatted high-entropy secrets."""
    engine = PIIEngine(enable_tier2=True, enable_tier3=False, entropy_threshold=4.5)
    vault = Vault(synthetic=False)

    # Highly random 32-character secret key with high entropy (>= 4.5 bits)
    raw_high_entropy_secret = "9fK7w2mP8xL1qA4zD6eR0tY3uI5oN8vB"
    sample_text = f"Here is the database secret key: {raw_high_entropy_secret}"

    redacted = engine.redact_text(sample_text, vault)
    assert "[SECRET_KEY_1]" in redacted
    assert raw_high_entropy_secret not in redacted

    rehydrated = vault.rehydrate(redacted)
    assert rehydrated == sample_text


def test_tier3_without_a_model_redacts_no_names_and_says_so():
    """Tier 3 is model-backed only; there is no regex heuristic behind it.

    This test previously asserted that "Dr. Sarah Connor" was redacted by the regex
    fallback. That fallback was deleted on 2026-09-02: measured over a 60-string prose
    corpus it fabricated a name in 25 of 25 ordinary business sentences, and under
    synthetic swapping the corrupted output was grammatical English no consumer could
    detect. The name genuinely is not redacted now, so that is what is asserted, together
    with the fact that the engine reports the gap instead of hiding it.

    See tests/test_person_precision_corpus.py for the full contract and its cost, and
    tests/test_tier3_onnx_ner.py for the model-backed path that does detect this name.
    """
    engine = PIIEngine(enable_tier2=False, enable_tier3=True)
    vault = Vault(synthetic=False)

    sample_text = "Please reach out to Dr. Sarah Connor for further details."
    redacted = engine.redact_text(sample_text, vault)

    assert redacted == sample_text, "no NER model is loaded, so nothing may be invented"
    assert engine.name_redaction_active is False

    coverage = engine.describe_ner_coverage()
    assert coverage["name_redaction_active"] is False
    assert "no heuristic fallback" in coverage["reason"]


def test_pii_payload_redaction():
    """Tests deep recursive payload redaction across OpenAI message schemas."""
    engine = PIIEngine(enable_tier2=True, enable_tier3=True)
    vault = Vault(synthetic=False)

    payload = {
        "model": "gpt-4",
        "messages": [{"role": "user", "content": "My email is alice@example.com"}],
        "temperature": 0.7,
    }

    redacted_payload = engine.redact_payload(payload, vault)

    assert redacted_payload["messages"][0]["content"] == "My email is [EMAIL_1]"
    assert vault.token_to_original["[EMAIL_1]"] == "alice@example.com"


def test_pii_synthetic_swapping():
    """Tests realistic unbracketed synthetic entity swapping (Method B)."""
    engine = PIIEngine(enable_tier2=True, enable_tier3=True)
    vault = Vault(synthetic=True)

    sample_text = "Patient John Doe visited our Boston clinic. Contact john.doe@example.com"
    redacted = engine.redact_text(sample_text, vault)

    # Asserts no bracket placeholders are present
    assert "[" not in redacted and "]" not in redacted
    assert "john.doe@example.com" not in redacted

    # "John Doe" survives: Tier 3 is model-backed only and no model is loaded here. The
    # deleted regex heuristic would have swapped it for a fabricated first name, which is
    # exactly the silent corruption this build refuses to produce. Structured identifiers
    # are unaffected, which is what this test is actually about.
    assert "John Doe" in redacted
    assert engine.name_redaction_active is False

    rehydrated = vault.rehydrate(redacted)
    assert rehydrated == sample_text


def test_dlp_redos_base64_obfuscation():
    """Verifies that oversized Base64 blobs are skipped gracefully within bounded execution time without ReDoS."""
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)
    vault = Vault(synthetic=False)

    base_secret = "AKIAIOSFODNN7EXAMPLE" * 1000
    encoded_secret = base64.b64encode(base_secret.encode("utf-8")).decode("utf-8")
    malicious_prompt = f"Please analyze this dataset: {encoded_secret}" * 10

    start_time = time.perf_counter()
    redacted = engine.redact_text(malicious_prompt, vault)
    duration = time.perf_counter() - start_time

    # 1.0 s, not 0.1. Measured on this machine the call takes 0.044-0.047 s, so the
    # old budget held 2.1x headroom -- inside the noise of a shared CI runner, which
    # duly failed it at 0.214 s on a tree with no engine change. Catastrophic
    # backtracking on this input runs for seconds to minutes, so a whole second still
    # catches it and leaves 21x. A gate that cries wolf teaches you to ignore red,
    # which is when a real one gets in.
    assert duration < 1.0, f"ReDoS detected! Execution took {duration} seconds"
    # Oversized base64 blobs are deliberately skipped to prevent regex denial of service
    assert encoded_secret in redacted


def test_oversized_base64_keeps_plaintext_boundary_detection():
    """Skipping an encoded interior must not hide nearby plaintext PII."""
    engine = PIIEngine(enable_tier2=False, enable_tier3=False)
    vault = Vault(synthetic=False)
    encoded_body = base64.b64encode(("attachment-data" * 1000).encode("utf-8")).decode("utf-8")

    redacted = engine.redact_text(
        f"Contact jane.doe@example.com | {encoded_body} | SSN 555-44-3333",
        vault,
    )

    assert encoded_body in redacted
    assert "jane.doe@example.com" not in redacted
    assert "555-44-3333" not in redacted


def test_tool_calls_and_embeddings_redaction():
    """Tests redaction inside agentic tool_calls and vector embeddings input fields."""
    engine = PIIEngine(enable_tier2=True, enable_tier3=True)
    vault = Vault(synthetic=False)

    # 1. Tool calls
    tool_payload = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "assistant",
                "tool_calls": [
                    {
                        "id": "call_123",
                        "type": "function",
                        "function": {
                            "name": "lookup_patient",
                            "arguments": '{"ssn": "555-44-3333", "email": "alice@example.com"}',
                        },
                    }
                ],
            },
            {"role": "user", "name": "John_Smith", "content": "Review patient data"},
        ],
    }

    redacted_tool = engine.redact_payload(tool_payload, vault)
    args_str = redacted_tool["messages"][0]["tool_calls"][0]["function"]["arguments"]
    assert "555-44-3333" not in args_str
    assert "alice@example.com" not in args_str
    assert "[SSN_1]" in args_str
    assert "[EMAIL_1]" in args_str
    assert "John_Smith" not in redacted_tool["messages"][1]["name"]

    # 2. Embeddings payload
    embed_payload = {
        "input": ["Patient John Smith SSN 555-44-3333", "Record for Bob 123-45-6789"],
        "model": "text-embedding-3-small",
    }
    redacted_embed = engine.redact_payload(embed_payload, vault)
    assert "555-44-3333" not in redacted_embed["input"][0]
    assert "123-45-6789" not in redacted_embed["input"][1]


def test_subword_boundary_safe_rehydration():
    """Ensures synthetic words like 'May' do not corrupt legitimate words like 'Maybe'."""
    vault = Vault(synthetic=True)
    vault.token_to_original["May"] = "Sarah"
    vault.max_token_length = 3

    text = "Maybe we should check with May tomorrow."
    rehydrated = vault.rehydrate(text)

    # 'Maybe' should remain 'Maybe', while standalone 'May' should be rehydrated to 'Sarah'
    assert "Maybe" in rehydrated
    assert "Sarahbe" not in rehydrated
    assert "check with Sarah tomorrow" in rehydrated


def test_anthropic_system_block_list_is_redacted():
    """A system prompt sent as content blocks must not reach the wire intact.

    Anthropic accepts `system` as a bare string or a list of blocks. Only the
    string form was redacted, so the block form left the value in the request
    while the proxy reported redaction as enabled.
    """
    engine = PIIEngine()
    vault = Vault()

    payload = {"system": [{"type": "text", "text": "Contact jane.doe@example.com"}]}
    redacted = engine.redact_payload(payload, vault)

    assert "jane.doe@example.com" not in json.dumps(redacted)


def test_responses_instructions_are_redacted():
    """The Responses API carries caller text outside both `messages` and `input`."""
    engine = PIIEngine()
    vault = Vault()

    payload = {"instructions": "Contact jane.doe@example.com", "input": ""}
    redacted = engine.redact_payload(payload, vault)

    assert "jane.doe@example.com" not in json.dumps(redacted)


def test_responses_input_items_are_redacted():
    """`input` items hold text in `content`, and tool items hold it outside `content`.

    Only bare strings in the `input` list were redacted, so every structured item
    shape the Responses API sends went through untouched.
    """
    engine = PIIEngine()
    vault = Vault()

    payload = {
        "input": [
            {"role": "user", "content": "Contact jane.doe@example.com"},
            {"role": "user", "content": [{"type": "input_text", "text": "Also jane.doe@example.com"}]},
            {"type": "function_call", "name": "send", "arguments": '{"email": "jane.doe@example.com"}'},
            {"type": "function_call_output", "call_id": "c1", "output": "sent to jane.doe@example.com"},
        ]
    }
    redacted = engine.redact_payload(payload, vault)

    assert "jane.doe@example.com" not in json.dumps(redacted)


def test_non_text_blocks_and_unknown_items_survive_redaction():
    """Redaction must not damage image blocks or item types it does not understand."""
    engine = PIIEngine()
    vault = Vault()

    payload = {
        "system": [{"type": "text", "text": "Contact jane.doe@example.com"}, {"type": "image", "source": "s3://x"}],
        "input": [{"type": "unknown_item", "opaque": 42}],
    }
    redacted = engine.redact_payload(payload, vault)

    assert redacted["system"][1] == {"type": "image", "source": "s3://x"}
    assert redacted["input"][0] == {"type": "unknown_item", "opaque": 42}


def test_fields_outside_the_known_shapes_are_redacted():
    """A passthrough proxy forwards every field, so every field has to be walked.

    Measured against a capture server: `user`, `metadata`, `tools` descriptions,
    `response_format` and unrecognised top-level fields all reached the provider
    with the value intact while the proxy reported redaction as enabled.
    """
    engine = PIIEngine()
    vault = Vault()

    payload = {
        "model": "gpt-4o",
        "user": "jane.doe@example.com",
        "notes": "unknown field jane.doe@example.com",
        "metadata": {"user_email": "jane.doe@example.com", "nested": {"deep": "jane.doe@example.com"}},
        "tools": [
            {
                "type": "function",
                "function": {"name": "send_mail", "description": "e.g. jane.doe@example.com"},
            }
        ],
        "response_format": {"json_schema": {"schema": {"title": "for jane.doe@example.com"}}},
    }
    redacted = engine.redact_payload(payload, vault)

    assert "jane.doe@example.com" not in json.dumps(redacted)


def test_structural_values_survive_deep_redaction():
    """Redacting structure breaks the request instead of protecting anyone.

    A rewritten function name stops the call routing and a rewritten schema stops
    it validating, so those keys are never touched.
    """
    engine = PIIEngine()
    vault = Vault()

    payload = {
        "model": "gpt-4o",
        "tools": [{"type": "function", "function": {"name": "send_mail", "description": "hi"}}],
        "response_format": {"type": "json_schema", "json_schema": {"schema": {"type": "object", "enum": ["a", "b"]}}},
    }
    redacted = engine.redact_payload(payload, vault)

    assert redacted["model"] == "gpt-4o"
    assert redacted["tools"][0]["type"] == "function"
    assert redacted["response_format"]["json_schema"]["schema"]["type"] == "object"
    assert redacted["response_format"]["json_schema"]["schema"]["enum"] == ["a", "b"]


def test_blobs_are_forwarded_without_inspection():
    """Scanning one base64 image costs more than the rest of the payload combined."""
    engine = PIIEngine()
    vault = Vault()

    blob = "data:image/png;base64," + base64.b64encode(b"x" * 200_000).decode()
    payload = {"attachment": blob, "notes": "about jane.doe@example.com"}
    redacted = engine.redact_payload(payload, vault)

    assert redacted["attachment"] == blob
    assert "jane.doe@example.com" not in redacted["notes"]


def test_operators_can_protect_additional_keys():
    """PAYLOAD_PROTECTED_KEYS is the escape hatch when a value must arrive verbatim."""
    engine = PIIEngine()
    original = settings.PAYLOAD_PROTECTED_KEYS
    try:
        settings.PAYLOAD_PROTECTED_KEYS = "notes"
        protected = engine.redact_payload({"notes": "jane.doe@example.com"}, Vault())
        assert protected["notes"] == "jane.doe@example.com"

        settings.PAYLOAD_PROTECTED_KEYS = ""
        walked = engine.redact_payload({"notes": "jane.doe@example.com"}, Vault())
        assert walked["notes"] != "jane.doe@example.com"
    finally:
        settings.PAYLOAD_PROTECTED_KEYS = original


def test_deep_redaction_can_be_turned_off():
    """The switch exists to reproduce the old behaviour, not because it is safe."""
    engine = PIIEngine()
    original = settings.ENABLE_DEEP_PAYLOAD_REDACTION
    try:
        settings.ENABLE_DEEP_PAYLOAD_REDACTION = False
        redacted = engine.redact_payload({"notes": "jane.doe@example.com"}, Vault())
        assert redacted["notes"] == "jane.doe@example.com"
    finally:
        settings.ENABLE_DEEP_PAYLOAD_REDACTION = original


def test_a_value_in_two_places_rehydrates_to_itself():
    """The same value under a walked and a deep-walked field must share one token.

    Minting a second token would make rehydration restore the placeholder rather
    than the original.
    """
    engine = PIIEngine()
    vault = Vault(synthetic=True)

    payload = {
        "messages": [{"role": "user", "content": "Email jane.doe@example.com"}],
        "metadata": {"copy": "jane.doe@example.com"},
    }
    egress = json.dumps(engine.redact_payload(payload, vault))
    assert "jane.doe@example.com" not in egress

    restored = json.loads(vault.rehydrate(egress))
    assert restored["messages"][0]["content"] == "Email jane.doe@example.com"
    assert restored["metadata"]["copy"] == "jane.doe@example.com"


def test_a_policy_can_claim_a_proprietary_field():
    """JSON is schemaless, so a deployment's own fields cannot be known in advance.

    A virtual key's policy naming a field is how an operator says the field is
    theirs: deep redaction leaves it alone and stops paying to walk it.
    """
    engine = PIIEngine()
    token = request_policy_ctx.set({"payload_skip_keys": ["internal_vision_blob"]})
    try:
        payload = {"internal_vision_blob": "B" * 20_000, "notes": "about jane.doe@example.com"}
        redacted = engine.redact_payload(payload, Vault())

        assert redacted["internal_vision_blob"] == "B" * 20_000
        assert "jane.doe@example.com" not in redacted["notes"]
    finally:
        request_policy_ctx.reset(token)


# 20,000 base64 characters of binary (not text), so the walk takes it for an attachment.
# A PNG signature in front, over the same number of bytes: periodic bytes alone are not
# proof of a file.
_BINARY_BLOB = base64.b64encode(b"\x89PNG\r\n\x1a\n" + (b"\x80\x81\x82" * 5000)[8:]).decode()
_SMALL_BINARY_BLOB = base64.b64encode(b"\x89PNG\r\n\x1a\n" + (b"\x80\x81\x82" * 50)[8:]).decode()  # 200 characters


def test_unmapped_blob_policy_skip_forwards_silently():
    engine = PIIEngine()
    original = settings.UNMAPPED_BLOB_POLICY
    try:
        settings.UNMAPPED_BLOB_POLICY = "skip"
        redacted = engine.redact_payload({"blob": _BINARY_BLOB}, Vault())
        assert redacted["blob"] == _BINARY_BLOB
    finally:
        settings.UNMAPPED_BLOB_POLICY = original


def test_unmapped_blob_policy_block_rejects_with_the_path():
    """Block refuses to forward a field it could not inspect.

    The path travels with the error so the operator can declare that field rather
    than guess which one tripped.
    """
    engine = PIIEngine()
    original = settings.UNMAPPED_BLOB_POLICY
    try:
        settings.UNMAPPED_BLOB_POLICY = "block"
        with pytest.raises(UnmappedBlobError) as excinfo:
            engine.redact_payload({"attachments": [{"data": _BINARY_BLOB}]}, Vault())

        assert excinfo.value.json_path == "attachments[0].data"
        assert excinfo.value.size_bytes == 20_000
    finally:
        settings.UNMAPPED_BLOB_POLICY = original


def test_a_claimed_field_is_not_rejected_even_when_blocking():
    """Declaring a field is what turns a rejection into a supported deployment."""
    engine = PIIEngine()
    original = settings.UNMAPPED_BLOB_POLICY
    token = request_policy_ctx.set({"payload_skip_keys": ["internal_vision_blob"]})
    try:
        settings.UNMAPPED_BLOB_POLICY = "block"
        redacted = engine.redact_payload({"internal_vision_blob": "B" * 20_000}, Vault())
        assert redacted["internal_vision_blob"] == "B" * 20_000
    finally:
        settings.UNMAPPED_BLOB_POLICY = original
        request_policy_ctx.reset(token)


def test_the_ceiling_and_policy_are_per_virtual_key():
    """One tenant can run on `block` while another is still onboarding.

    Settings resolve through the request policy first, so a role naming either of
    these overrides the global value for that key's traffic only.
    """
    engine = PIIEngine()
    token = request_policy_ctx.set(
        {"UNMAPPED_BLOB_POLICY": "block", "PAYLOAD_MAX_REDACT_STRING_LENGTH": 100}
    )
    try:
        with pytest.raises(UnmappedBlobError) as excinfo:
            engine.redact_payload({"blob": _SMALL_BINARY_BLOB}, Vault())
        assert excinfo.value.size_bytes == 200
    finally:
        request_policy_ctx.reset(token)

    # The same payload is fine under the global defaults.
    assert engine.redact_payload({"blob": _SMALL_BINARY_BLOB}, Vault())["blob"] == _SMALL_BINARY_BLOB


def test_anthropic_tool_result_content_is_redacted():
    """A tool_result nests its own content, as a string or as further blocks.

    Only each block's `text` was being redacted, so a tool result carrying personal
    data reached the provider intact.
    """
    engine = PIIEngine()

    as_string = engine.redact_payload(
        {"messages": [{"role": "user", "content": [{"type": "tool_result", "content": "found jane.doe@example.com"}]}]},
        Vault(),
    )
    assert "jane.doe@example.com" not in json.dumps(as_string)

    as_blocks = engine.redact_payload(
        {
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "tool_result", "content": [{"type": "text", "text": "found jane.doe@example.com"}]}
                    ],
                }
            ]
        },
        Vault(),
    )
    assert "jane.doe@example.com" not in json.dumps(as_blocks)


def test_nested_tool_results_past_the_bound_are_refused():
    """Nesting is caller controlled, so the descent has to stop -- and where it stops,
    the payload must not go out.

    This test used to assert the opposite: that the value buried past the bound came
    through in clear ("the walk followed the chain past its bound"). That forwarded
    jane.doe@example.com to the provider unredacted. The refusal is the depth error the
    API already turns into a 400.
    """
    engine = PIIEngine()

    deep = {"type": "tool_result", "content": "jane.doe@example.com"}
    for _ in range(200):
        deep = {"type": "tool_result", "content": [deep]}

    payload = {
        "messages": [{"role": "user", "content": [{"type": "text", "text": "shallow bob@example.com"}, deep]}]
    }
    with pytest.raises(ValueError, match="Maximum payload nesting depth exceeded"):
        engine.redact_payload(payload, Vault())


def test_realistic_tool_result_nesting_is_redacted_in_full():
    """The bound sits far past real payloads, which nest one or two deep."""
    engine = PIIEngine()

    deep = {"type": "tool_result", "content": "jane.doe@example.com"}
    for _ in range(3):
        deep = {"type": "tool_result", "content": [deep]}

    redacted = engine.redact_payload({"messages": [{"role": "user", "content": [deep]}]}, Vault())

    assert "jane.doe@example.com" not in json.dumps(redacted)


def test_replayed_tool_use_input_is_redacted():
    """An Anthropic tool_use block carries its arguments as a JSON object in `input`,
    at any depth and under keys that may collide with protected ones."""
    engine = PIIEngine()

    tool_use = {
        "type": "tool_use",
        "id": "toolu_1",
        "name": "send_mail",
        "input": {"to": "jane.doe@example.com", "meta": {"type": "bob@example.com"}},
    }
    payload = {
        "messages": [
            {"role": "assistant", "content": [tool_use]},
            {"role": "user", "content": [{"type": "tool_result", "content": [dict(tool_use, id="toolu_2")]}]},
        ]
    }
    redacted = engine.redact_payload(payload, Vault())
    serialised = json.dumps(redacted)

    assert "jane.doe@example.com" not in serialised
    assert "bob@example.com" not in serialised, "a tool's own key named `type` is not a protected key"
    assert redacted["messages"][0]["content"][0]["name"] == "send_mail"


def test_responses_reasoning_summary_and_custom_tool_input_are_redacted():
    engine = PIIEngine()

    payload = {
        "input": [
            {"type": "reasoning", "id": "rs_1", "summary": [{"type": "summary_text", "text": "asked about jane.doe@example.com"}]},
            {"type": "custom_tool_call", "call_id": "c1", "name": "shell", "input": "mail bob@example.com"},
        ]
    }
    redacted = engine.redact_payload(payload, Vault())
    serialised = json.dumps(redacted)

    assert "jane.doe@example.com" not in serialised
    assert "bob@example.com" not in serialised
    assert redacted["input"][0]["id"] == "rs_1"


@pytest.mark.parametrize("property_name", ["type", "format", "role", "index", "model"])
def test_a_schema_property_named_like_a_protected_key_is_still_redacted(property_name):
    """Protected keys matched by name at any depth, so a property *called* `type` was
    skipped wholesale, description and all."""
    engine = PIIEngine()

    schema = {
        "type": "object",
        "properties": {property_name: {"type": "string", "description": "send to jane.doe@example.com"}},
    }
    payload = {"messages": [], "tools": [{"type": "function", "function": {"name": "f", "parameters": schema}}]}
    redacted = engine.redact_payload(payload, Vault())

    assert "jane.doe@example.com" not in json.dumps(redacted)
    walked = redacted["tools"][0]["function"]["parameters"]
    assert walked["type"] == "object", "the `type` keyword itself is still protected"
    assert walked["properties"][property_name]["type"] == "string"


def test_enum_values_holding_pii_are_redacted_consistently():
    """Skipping `enum` sent an email in an enum to the provider in clear. Tokenised,
    the same value gets the same token wherever it appears, so the schema stays valid
    and the model's use of it rehydrates."""
    engine = PIIEngine()
    vault = Vault()

    payload = {
        "messages": [{"role": "user", "content": "notify jane.doe@example.com"}],
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "notify",
                    "parameters": {"properties": {"to": {"type": "string", "enum": ["jane.doe@example.com", "ops"]}}},
                },
            }
        ],
    }
    redacted = engine.redact_payload(payload, vault)

    enum = redacted["tools"][0]["function"]["parameters"]["properties"]["to"]["enum"]
    assert "jane.doe@example.com" not in json.dumps(redacted)
    assert enum[1] == "ops"
    assert enum[0] in redacted["messages"][0]["content"], "the enum and the prompt must share one token"


@pytest.mark.parametrize("keyword", ["enum", "const", "examples", "default"])
def test_structured_schema_values_are_redacted_under_any_key(keyword):
    """`enum`, `const`, `examples` and `default` hold JSON data, not schema: a member like
    `{"type": <email>}` must not have its `type` skipped as if it were a keyword."""
    engine = PIIEngine()

    member = {"type": "jane.doe@example.com", "format": "bob@example.com"}
    value = [member] if keyword in ("enum", "examples") else member
    payload = {
        "messages": [],
        "tools": [{"type": "function", "function": {"name": "f", "parameters": {"properties": {"to": {keyword: value}}}}}],
    }
    redacted = engine.redact_payload(payload, Vault())
    serialised = json.dumps(redacted)

    assert "jane.doe@example.com" not in serialised
    assert "bob@example.com" not in serialised


@pytest.mark.parametrize("keyword", ["enum", "const", "examples", "default"])
def test_operator_protected_keys_still_hold_inside_schema_data(keyword, monkeypatch):
    """Only the built-in structural keys are dropped inside schema data. A key the operator
    protected is a promise that its value goes out unchanged, wherever it sits."""
    monkeypatch.setattr(settings, "PAYLOAD_PROTECTED_KEYS", "name")
    engine = PIIEngine()

    member = {"name": "jane.doe@example.com", "type": "bob@example.com"}
    value = [member] if keyword in ("enum", "examples") else member
    payload = {
        "messages": [],
        "tools": [{"type": "function", "function": {"name": "f", "parameters": {"properties": {"to": {keyword: value}}}}}],
    }
    redacted = engine.redact_payload(payload, Vault())
    serialised = json.dumps(redacted)

    assert "jane.doe@example.com" in serialised, "the operator-protected `name` must go out unchanged"
    assert "bob@example.com" not in serialised, "the built-in `type` is only a field name here"


def test_a_role_skip_key_that_is_also_built_in_still_holds_inside_schema_data():
    """A role listing `type` in payload_skip_keys wants it through unchanged, even where
    the built-in meaning of `type` does not apply."""
    engine = PIIEngine()
    payload = {
        "messages": [],
        "tools": [
            {
                "type": "function",
                "function": {"name": "f", "parameters": {"properties": {"to": {"enum": [{"type": "jane.doe@example.com"}]}}}},
            }
        ],
    }
    token = request_policy_ctx.set({"payload_skip_keys": ["type"]})
    try:
        redacted = engine.redact_payload(payload, Vault())
    finally:
        request_policy_ctx.reset(token)

    assert "jane.doe@example.com" in json.dumps(redacted)


def test_non_text_blocks_survive_tool_result_handling():
    """Image parts have no text and must come through untouched."""
    engine = PIIEngine()

    payload = {
        "messages": [
            {"role": "user", "content": [{"type": "image", "source": {"url": "s3://bucket/x.png"}}]}
        ]
    }
    redacted = engine.redact_payload(payload, Vault())

    assert redacted["messages"][0]["content"][0]["source"]["url"] == "s3://bucket/x.png"
