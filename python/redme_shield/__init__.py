"""Redme Shield for Python. The engine is the single module `redmeshield`; this package re-exports its public names
and holds the command line (`python -m redme_shield`, installed as `redme-shield`)."""
import importlib.util
import os
import sys


def _use_the_engine_installed_with_this_package() -> None:
    """`python -m` puts the current folder first on the import path, so a file named redmeshield.py in that folder (an
    older copy made by hand) would be imported in place of the engine that was installed with this package. The
    engine next to this package is loaded under its name first, unless a module of that name is already loaded."""
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "redmeshield.py")
    if "redmeshield" in sys.modules or not os.path.isfile(path):
        return
    spec = importlib.util.spec_from_file_location("redmeshield", path)
    if spec is None or spec.loader is None:
        return
    module = importlib.util.module_from_spec(spec)
    sys.modules["redmeshield"] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop("redmeshield", None)
        raise


_use_the_engine_installed_with_this_package()

from redmeshield import (  # noqa: E402
    CRAWLER_SNAPSHOT, EDITION, SDK_VERSION, VERSION, Shield, ShieldMiddleware, ShieldWSGIMiddleware, __version__,
    canonical_email, format_ecs,
    collect_runtime_sbom, crawler_operators, email_hash, fetch_crawler_ranges, rule_is_too_broad,
)

__all__ = [
    "Shield", "ShieldMiddleware", "ShieldWSGIMiddleware", "canonical_email", "collect_runtime_sbom", "email_hash",
    "format_ecs",
    "rule_is_too_broad", "crawler_operators", "fetch_crawler_ranges", "CRAWLER_SNAPSHOT", "SDK_VERSION", "VERSION",
    "__version__", "EDITION",
]
