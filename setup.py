"""Build script for the Python distribution (metadata lives in pyproject.toml).

Only the long description is computed here: README.md is written for the repository, so its relative image and
document links are pointed at the tag of this release, where the package index can resolve them."""
import pathlib
import re

from setuptools import setup

ROOT = pathlib.Path(__file__).parent
VERSION = re.search(r'^version = "([0-9]+\.[0-9]+\.[0-9]+)"$', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M).group(1)
REPO = "https://github.com/ai3inc/redme-shield"
RAW = f"https://raw.githubusercontent.com/ai3inc/redme-shield/v{VERSION}/"
BLOB = f"{REPO}/blob/v{VERSION}/"


def long_description() -> str:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    text = re.sub(r'(<img\b[^>]*?\bsrc=")(?!https?:)([^"]+)"', lambda m: f'{m.group(1)}{RAW}{m.group(2)}"', text)
    text = re.sub(r'(<a\b[^>]*?\bhref=")(?!https?:|mailto:|#)([^"]+)"', lambda m: f'{m.group(1)}{BLOB}{m.group(2)}"', text)
    text = re.sub(r"(!\[[^\]]*\]\()(?!https?:)([^)\s]+)\)", lambda m: f"{m.group(1)}{RAW}{m.group(2)})", text)
    text = re.sub(r"(?<!!)(\[[^\]]+\]\()(?!https?:|mailto:|#)([^)\s]+)\)", lambda m: f"{m.group(1)}{BLOB}{m.group(2)})", text)
    return text


setup(long_description=long_description(), long_description_content_type="text/markdown")
