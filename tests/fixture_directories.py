"""Synthetic, per-credential model receipts for offline generator tests."""
import json
import tempfile
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

import cpa_account_injector as core
import site_inventory


def write_directories(config, *scopes):
    root = Path(config).resolve().parent
    if not root.is_relative_to(Path(tempfile.gettempdir()).resolve()):
        raise AssertionError("test directories must stay in the temporary fixture")
    data = {}
    for section, address, key, models in scopes:
        base = core.normalize_base_url(address, section)
        host = urlsplit(base).hostname
        if not host.endswith(".invalid") or not key.startswith("synthetic-"):
            raise AssertionError("only synthetic sites and credentials are supported")
        binding = site_inventory.credential_model_binding(base, key, section)
        records = data.setdefault(host, {"site": {"credential_model_lists": {}}})["site"]["credential_model_lists"]
        records[binding] = {"section": section, "source": base + "/models", "complete": True,
                            "fetched_at": datetime.now().astimezone().isoformat(timespec="seconds"),
                            "models": list(models)}
    (root / "site_model_inventory.json").write_text(json.dumps(data), encoding="utf-8")


def current_directory(section, address, key, models):
    """Supply one synthetic successful directory in the current selection phase."""
    from contextlib import contextmanager
    from unittest.mock import patch
    from probe import ProbeResult, catalog_request_url

    base = core.normalize_base_url(address, section)
    host = urlsplit(base).hostname
    if not host.endswith(".invalid") or not key.startswith("synthetic-"):
        raise AssertionError("only synthetic sites and credentials are supported")
    result = ProbeResult(host=host, section=section, origin=base, api_key=key, attempted=True,
                         http_status=200, models_source=catalog_request_url(base, section), models=list(models))
    original = core.credential_scope_conflicts

    def select(*args, **kwargs):
        core.PROBE_RESULTS.append(result)
        return original(*args, **kwargs)

    @contextmanager
    def observed():
        with patch.object(core, "PROBE_RESULTS", []), patch.object(core, "credential_scope_conflicts", select):
            yield

    return observed()


def single_directory_batch(config, section, address, key):
    """Pair one test observation with the exact fixture input for offline replay."""
    import hashlib
    from probe import catalog_request_url

    config = Path(config).resolve()
    base = core.normalize_base_url(address, section)
    host = urlsplit(base).hostname
    if (not config.is_relative_to(Path(tempfile.gettempdir()).resolve())
            or not host.endswith(".invalid") or not key.startswith("synthetic-")):
        raise AssertionError("only temporary synthetic directories are supported")
    path = config.with_name("site_model_inventory.json")
    data = json.loads(path.read_text(encoding="utf8"))
    binding = site_inventory.credential_model_binding(base, key, section)
    record = data[host]["site"]["credential_model_lists"][binding]
    assert record["complete"] and record["section"] == section and record["models"]
    record["source"] = catalog_request_url(base, section)
    path.write_text(json.dumps(data), encoding="utf8")
    stamp = record["fetched_at"]
    batch = config.with_name("batch.json")
    batch.write_text(json.dumps({
        "source_config_sha256": hashlib.sha256(config.read_bytes()).hexdigest(),
        "started_at": stamp, "captured_at": stamp, "directory": [{
            "host": host, "source": record["source"], "checked_at": stamp,
            "status": 200, "attempted": True, "section": section,
            "evidence_status": "complete_directory", "models": record["models"]}]}), encoding="utf8")
    return batch
