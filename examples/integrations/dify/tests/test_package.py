from pathlib import Path

import yaml
from dify_plugin import ModelProvider
from dify_plugin.core.utils.class_loader import load_single_subclass_from_source

from models.llm.llm import MASKING_MODES

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = yaml.safe_load((ROOT / "manifest.yaml").read_text(encoding="utf-8"))
PROVIDER = yaml.safe_load((ROOT / MANIFEST["plugins"]["models"][0]).read_text(encoding="utf-8"))
FIELDS = {f["variable"]: f for f in PROVIDER["model_credential_schema"]["credential_form_schemas"]}


def test_files_named_in_the_manifest_exist():
    assert (ROOT / MANIFEST["privacy"]).is_file()
    assert (ROOT / "_assets" / MANIFEST["icon"]).is_file()
    sources = PROVIDER["extra"]["python"]
    for source in [sources["provider_source"], *sources["model_sources"]]:
        assert (ROOT / source).is_file()


def test_the_form_offers_what_the_code_accepts():
    offered = {option["value"] for option in FIELDS["masking_mode"]["options"]}
    assert offered == {"proxy_default", *MASKING_MODES}
    assert FIELDS["api_key"]["type"] == "secret-input"
    assert FIELDS["proxy_url"]["required"] is True


def test_provider_class_loads():
    cls = load_single_subclass_from_source(
        module_name="provider.llm_shield_proxy",
        script_path=str(ROOT / "provider" / "llm_shield_proxy.py"),
        parent_type=ModelProvider,
    )
    assert cls.__name__ == "LLMShieldProxyProvider"
