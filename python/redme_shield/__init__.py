"""Redme Shield for Python. The engine is the single module `redmeshield`; this package re-exports its public names
and holds the command line (`python -m redme_shield`, installed as `redme-shield`)."""
from redmeshield import (
    CRAWLER_SNAPSHOT, SDK_VERSION, VERSION, Shield, ShieldMiddleware, ShieldWSGIMiddleware, canonical_email, collect_runtime_sbom,
    crawler_operators, email_hash, fetch_crawler_ranges, rule_is_too_broad,
)

__all__ = [
    "Shield", "ShieldMiddleware", "ShieldWSGIMiddleware", "canonical_email", "collect_runtime_sbom", "email_hash",
    "rule_is_too_broad", "crawler_operators", "fetch_crawler_ranges", "CRAWLER_SNAPSHOT", "SDK_VERSION", "VERSION",
]
