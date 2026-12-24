"""Build the package description from README.md with absolute links.

PyPI shows the README as the project page and cannot resolve a path inside the
repository. README.md keeps its relative links, which is what GitHub needs; this
file rewrites them in the metadata only. Everything else is in pyproject.toml.
"""

import re
from pathlib import Path
from urllib.parse import urljoin

from setuptools import setup

REPO_URL = "https://github.com/ninadphalak/LLM-Shield-Proxy"
RAW_URL = "https://raw.githubusercontent.com/ninadphalak/LLM-Shield-Proxy/main/"
IMAGE_SUFFIXES = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp")

# Code is matched first and returned as it is, so an example of a link stays an
# example. The other branches stop right before a link target: Markdown inline,
# Markdown reference definition, HTML attribute.
LINK = re.compile(
    r"""(?P<code>^[ \t]*```.*?^[ \t]*```|`[^`\n]*`)
      | (?P<lead>\]\([ \t]*<?|^[ \t]{0,3}\[(?!\^)[^\]\n]+\]:[ \t]*<?|\b(?:src|href)=["'])
        (?P<target>[^\s<>()"']+)""",
    re.MULTILINE | re.DOTALL | re.VERBOSE,
)


def absolute_url(target: str) -> str:
    if re.match(r"[A-Za-z][A-Za-z0-9+.-]*:|//", target):
        return target
    if target.startswith("#"):
        return REPO_URL + target
    path = target.split("#")[0].split("?")[0]
    # A folder is told apart by its trailing slash, not by looking at the disk:
    # the wheel is built from the sdist, which does not carry every folder.
    if path.endswith("/"):
        base = REPO_URL + "/tree/main/"
    elif path.lower().endswith(IMAGE_SUFFIXES):
        base = RAW_URL
    else:
        base = REPO_URL + "/blob/main/"
    return urljoin(base, target.lstrip("/"))


def package_description(readme: str) -> str:
    return LINK.sub(
        lambda m: m["code"] if m["code"] else m["lead"] + absolute_url(m["target"]),
        readme,
    )


setup(
    long_description=package_description((Path(__file__).parent / "README.md").read_text(encoding="utf-8")),
    long_description_content_type="text/markdown",
)
