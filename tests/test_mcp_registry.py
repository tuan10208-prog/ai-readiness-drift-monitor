#!/usr/bin/env python3
"""Deterministic unit tests ($0 live network calls) for Official MCP Registry server.json & OIDC workflow."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import re
import sys
import tomllib
import unittest
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src import engine  # noqa: E402
from src.mcp_server import SERVER_VERSION, handle_mcp_request  # noqa: E402

SCHEMA_2025_12_11_URL = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
EXPECTED_SERVER_NAME = "io.github.tuan10208-prog/ai-readiness-drift-monitor"
EXPECTED_REMOTE_URL = "https://mcp.apify.com?tools=aurelia-labs/ai-readiness-drift-monitor"
EXPECTED_WEBSITE_URL = "https://apify.com/aurelia-labs/ai-readiness-drift-monitor"
EXPECTED_REPO_URL = "https://github.com/tuan10208-prog/ai-readiness-drift-monitor"
EXPECTED_ICON_URL = "https://raw.githubusercontent.com/tuan10208-prog/ai-readiness-drift-monitor/main/assets/icon.png"
EXPECTED_MCPB_URL = (
    "https://github.com/tuan10208-prog/ai-readiness-drift-monitor/releases/download/"
    "v1.3.0/ai-readiness-drift-monitor.mcpb"
)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_SUBMISSION_BYTES = 128 * 1024
MAX_STRING_BYTES = 4096

SERVER_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.-]*[a-zA-Z0-9]/[a-zA-Z0-9][a-zA-Z0-9._-]*[a-zA-Z0-9]$")
GITHUB_URL_RE = re.compile(r"^https?://(www\.)?github\.com/[\w.-]+/[\w.-]+/?$")
VERSION_RANGE_RE = re.compile(
    r"^\s*(?:(?:\^|~|>=|<=|>|<|=)\s*v?\d|v?\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z.-]+)?\s+(?:-|(\|\|))\s+)"
)
BLOCKED_REMOTE_SUFFIXES = (
    "localhost",
    "internal",
    "local",
    "home.arpa",
    "localtest.me",
    "lvh.me",
    "vcap.me",
)


def validate_server_manifest(data: dict[str, object]) -> list[str]:
    """Validate a server.json dict against 2025-12-11 schema and Official MCP Registry semantic rules."""
    errors: list[str] = []

    if data.get("$schema") != SCHEMA_2025_12_11_URL:
        errors.append(f"$schema must equal {SCHEMA_2025_12_11_URL!r}")

    name = data.get("name")
    if not isinstance(name, str) or not (3 <= len(name) <= 200) or not SERVER_NAME_RE.match(name):
        errors.append(f"invalid server name: {name!r}")

    description = data.get("description")
    if not isinstance(description, str) or not description.strip() or len(description) > 100:
        errors.append("description must be a non-empty string <= 100 characters")

    title = data.get("title")
    if title is not None:
        if not isinstance(title, str) or not title.strip() or len(title) > 100:
            errors.append("title must be a non-whitespace string <= 100 characters")

    version = data.get("version")
    if (
        not isinstance(version, str)
        or not version.strip()
        or len(version) > 255
        or version == "latest"
        or bool(VERSION_RANGE_RE.match(version))
        or any(tok in version for tok in ("*", ".x", ".X"))
    ):
        errors.append(f"invalid server version: {version!r}")

    website_url = data.get("websiteUrl")
    if website_url is not None:
        if not isinstance(website_url, str):
            errors.append("websiteUrl must be a string")
        else:
            parsed_site = urlparse(website_url)
            if parsed_site.scheme != "https" or not parsed_site.hostname:
                errors.append(f"websiteUrl must be an HTTPS URL with host: {website_url!r}")
            if any(ch in website_url for ch in "\"'<> \t\n\r"):
                errors.append("websiteUrl contains disallowed characters")

    repository = data.get("repository")
    if repository is not None:
        if not isinstance(repository, dict):
            errors.append("repository must be an object")
        else:
            if repository.get("source") != "github":
                errors.append(f"unsupported repository.source: {repository.get('source')!r}")
            repo_url = repository.get("url")
            if not isinstance(repo_url, str) or not GITHUB_URL_RE.match(repo_url):
                errors.append(f"invalid repository.url: {repo_url!r}")

    packages = data.get("packages")
    remotes = data.get("remotes")
    if not packages and not remotes and not website_url:
        errors.append("must provide at least one package, remote, or websiteUrl")

    icons = data.get("icons")
    if icons is not None:
        if not isinstance(icons, list):
            errors.append("icons must be a list")
        else:
            for idx, icon in enumerate(icons):
                if not isinstance(icon, dict):
                    errors.append(f"icons[{idx}] must be an object")
                    continue
                src = icon.get("src")
                if not isinstance(src, str) or not src.startswith("https://"):
                    errors.append(f"icons[{idx}].src must be an HTTPS URL: {src!r}")

    if packages is not None:
        if not isinstance(packages, list):
            errors.append("packages must be a list")
        else:
            for idx, pkg in enumerate(packages):
                if not isinstance(pkg, dict):
                    errors.append(f"packages[{idx}] must be an object")
                    continue
                reg_type = pkg.get("registryType")
                ident = pkg.get("identifier")
                if reg_type == "mcpb":
                    if not isinstance(ident, str) or "mcp" not in ident.lower() or not ident.startswith("https://"):
                        errors.append(f"packages[{idx}].identifier must be HTTPS URL containing 'mcp': {ident!r}")
                    sha = pkg.get("fileSha256")
                    if not isinstance(sha, str) or not SHA256_RE.match(sha):
                        errors.append(f"packages[{idx}].fileSha256 must be 64 lowercase hex chars: {sha!r}")
                    if "registryBaseUrl" in pkg:
                        errors.append(f"packages[{idx}] must not declare registryBaseUrl for mcpb")
                transport = pkg.get("transport")
                if not isinstance(transport, dict) or transport.get("type") not in ("stdio", "streamable-http", "sse"):
                    errors.append(f"packages[{idx}].transport invalid: {transport!r}")

    if remotes is not None:
        if not isinstance(remotes, list):
            errors.append("remotes must be a list")
        else:
            for idx, remote in enumerate(remotes):
                if not isinstance(remote, dict):
                    errors.append(f"remotes[{idx}] must be an object")
                    continue
                if remote.get("type") not in ("streamable-http", "sse"):
                    errors.append(f"remotes[{idx}].type unsupported: {remote.get('type')!r}")
                remote_url = remote.get("url")
                if not isinstance(remote_url, str) or not remote_url or re.search(r"\s", remote_url):
                    errors.append(f"remotes[{idx}].url invalid: {remote_url!r}")
                else:
                    if len(remote_url.encode("utf-8")) > MAX_STRING_BYTES:
                        errors.append(f"remotes[{idx}].url exceeds {MAX_STRING_BYTES} bytes")
                    parsed_remote = urlparse(remote_url)
                    host = (parsed_remote.hostname or "").lower().rstrip(".")
                    if parsed_remote.scheme != "https" or not host or parsed_remote.username or parsed_remote.password:
                        errors.append(f"remotes[{idx}].url must be clean HTTPS URL: {remote_url!r}")
                    elif any(host == s or host.endswith(f".{s}") for s in BLOCKED_REMOTE_SUFFIXES):
                        errors.append(f"remotes[{idx}].url uses disallowed internal/local host: {host!r}")
                    else:
                        try:
                            ip = ipaddress.ip_address(host)
                        except ValueError:
                            if "." not in host:
                                errors.append(f"remotes[{idx}].url host must be FQDN: {host!r}")
                        else:
                            if not ip.is_global:
                                errors.append(f"remotes[{idx}].url IP must be public: {host!r}")

                headers = remote.get("headers")
                if headers is not None:
                    if not isinstance(headers, list):
                        errors.append(f"remotes[{idx}].headers must be a list")
                    else:
                        for h_idx, hdr in enumerate(headers):
                            if isinstance(hdr, dict) and hdr.get("isRequired") is True:
                                errors.append(f"remotes[{idx}].headers[{h_idx}] must not declare isRequired=true")

    meta = data.get("_meta")
    if meta is not None:
        if not isinstance(meta, dict):
            errors.append("_meta must be an object")
        elif "io.modelcontextprotocol.registry/publisher-provided" in meta:
            pub_bytes = len(
                json.dumps(meta["io.modelcontextprotocol.registry/publisher-provided"], separators=(",", ":")).encode(
                    "utf-8"
                )
            )
            if pub_bytes > MAX_STRING_BYTES:
                errors.append("_meta publisher-provided exceeds 4096 bytes")

    compact_bytes = len(json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    if compact_bytes > MAX_SUBMISSION_BYTES:
        errors.append(f"compact submission exceeds {MAX_SUBMISSION_BYTES} bytes ({compact_bytes})")

    return errors


class McpRegistryManifestTests(unittest.TestCase):
    def test_server_json_passes_schema_and_semantic_rules(self) -> None:
        raw_bytes = (ROOT / "server.json").read_bytes()
        self.assertFalse(raw_bytes.startswith(b"\xef\xbb\xbf"), "server.json must not have UTF-8 BOM")
        data = json.loads(raw_bytes.decode("utf-8"))

        errors = validate_server_manifest(data)
        self.assertEqual(errors, [], msg=f"Unexpected validation errors: {errors}")

        self.assertEqual(data["$schema"], SCHEMA_2025_12_11_URL)
        self.assertEqual(data["name"], EXPECTED_SERVER_NAME)
        self.assertEqual(data["websiteUrl"], EXPECTED_WEBSITE_URL)
        self.assertEqual(data["repository"]["url"], EXPECTED_REPO_URL)
        self.assertEqual(data["repository"]["source"], "github")
        self.assertRegex(data["repository"]["id"], r"^\d+$")
        self.assertLessEqual(len(data["description"]), 100)

        self.assertEqual(
            data["icons"],
            [{"src": EXPECTED_ICON_URL, "mimeType": "image/png", "sizes": ["512x512"]}],
        )
        self.assertEqual(len(data["packages"]), 1)
        pkg = data["packages"][0]
        self.assertEqual(pkg["registryType"], "mcpb")
        self.assertEqual(pkg["identifier"], EXPECTED_MCPB_URL)
        self.assertEqual(pkg["transport"], {"type": "stdio"})
        self.assertRegex(pkg["fileSha256"], SHA256_RE)

        from scripts.build_mcpb import build_mcpb

        built = build_mcpb(project_root=ROOT)
        self.assertEqual(pkg["fileSha256"], built["sha256"])

        self.assertEqual(
            data["remotes"],
            [{"type": "streamable-http", "url": EXPECTED_REMOTE_URL}],
        )
        for remote in data["remotes"]:
            self.assertNotIn("headers", remote)

    def test_server_json_matches_project_versions_and_actor_slug(self) -> None:
        server_json = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        actor_json = json.loads((ROOT / ".actor" / "actor.json").read_text(encoding="utf-8"))
        readme = (ROOT / "README.md").read_text(encoding="utf-8")

        init_resp = handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert init_resp is not None
        mcp_version = init_resp["result"]["serverInfo"]["version"]

        self.assertEqual(server_json["version"], "1.3.0")
        self.assertEqual(server_json["version"], pyproject["project"]["version"])
        self.assertEqual(server_json["version"], mcp_version)
        self.assertEqual(server_json["version"], SERVER_VERSION)
        self.assertEqual(server_json["version"], engine.__version__)
        self.assertEqual(actor_json["version"], "1.3")
        self.assertIn(f"aurelia-labs/{actor_json['name']}", server_json["remotes"][0]["url"])
        self.assertIn(EXPECTED_SERVER_NAME, readme)

    def test_validator_rejects_invalid_manifest_edge_cases(self) -> None:
        base = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))

        bad_desc = {**base, "description": "x" * 101}
        self.assertTrue(validate_server_manifest(bad_desc))

        bad_ver = {**base, "version": "^1.2.0"}
        self.assertTrue(validate_server_manifest(bad_ver))

        bad_latest = {**base, "version": "latest"}
        self.assertTrue(validate_server_manifest(bad_latest))

        bad_remote = {**base, "remotes": [{"type": "streamable-http", "url": "http://localhost:8080/mcp"}]}
        self.assertTrue(validate_server_manifest(bad_remote))

        bad_required_header = {
            **base,
            "remotes": [
                {
                    "type": "streamable-http",
                    "url": EXPECTED_REMOTE_URL,
                    "headers": [{"name": "Authorization", "isRequired": True, "isSecret": True}],
                }
            ],
        }
        self.assertTrue(validate_server_manifest(bad_required_header))

        oversized = {**base, "_meta": {"io.modelcontextprotocol.registry/publisher-provided": {"pad": "a" * 5000}}}
        self.assertTrue(validate_server_manifest(oversized))

    def test_publish_mcp_workflow_oidc_pipeline_and_security(self) -> None:
        template_wf_path = ROOT / "templates" / "github-workflows" / "publish-mcp.yml"
        candidate_paths = (
            template_wf_path,
            ROOT / ".github" / "workflows" / "publish-mcp.yml",
        )
        wf_path = next((p for p in candidate_paths if p.is_file()), None)
        self.assertIsNotNone(
            wf_path,
            "Missing workflow template at templates/github-workflows/publish-mcp.yml (or .github/workflows/publish-mcp.yml)",
        )
        assert wf_path is not None
        self.assertTrue(
            template_wf_path.is_file(),
            "Workflow template must remain available at templates/github-workflows/publish-mcp.yml",
        )

        text = wf_path.read_text(encoding="utf-8")
        self.assertNotIn("\t", text, "YAML workflow must use spaces, never tabs")

        for required_fragment in (
            "id-token: write",
            "contents: read",
            "branches:",
            "- main",
            "- server.json",
            "- .github/workflows/publish-mcp.yml",
            'tags:',
            '- "v*"',
            "workflow_dispatch:",
            "MCP_PUBLISHER_VERSION: v1.8.23",
            "sigstore/cosign-installer@",
            "cosign verify-blob",
            "https://github.com/modelcontextprotocol/registry/.github/workflows/release.yml@refs/tags/${MCP_PUBLISHER_VERSION}",
            "https://token.actions.githubusercontent.com",
            "pytest -v",
            "mcp-publisher validate server.json",
            "mcp-publisher login github-oidc",
            "mcp-publisher publish server.json",
            "https://registry.modelcontextprotocol.io/v0.1/servers?search=ai-readiness-drift-monitor",
        ):
            self.assertIn(required_fragment, text, f"Workflow missing required fragment: {required_fragment}")

        # Order invariant: validate -> login github-oidc -> publish -> live verify
        idx_validate = text.index("run: mcp-publisher validate server.json")
        idx_login = text.index("run: mcp-publisher login github-oidc")
        idx_publish = text.index("mcp-publisher publish server.json")
        idx_verify = text.index("https://registry.modelcontextprotocol.io/v0.1/servers?search=ai-readiness-drift-monitor")
        self.assertLess(idx_validate, idx_login)
        self.assertLess(idx_login, idx_publish)
        self.assertLess(idx_publish, idx_verify)

        # Ensure no static personal tokens or secrets are hardcoded anywhere in manifest or workflow
        combined = text + "\n" + (ROOT / "server.json").read_text(encoding="utf-8")
        for secret_prefix in ("apify_api_", "ghp_", "github_pat_", "MCP_GITHUB_TOKEN"):
            self.assertNotIn(secret_prefix, combined)

    def test_mit_license_present_and_matches_pyproject(self) -> None:
        license_bytes = (ROOT / "LICENSE").read_bytes()
        self.assertFalse(license_bytes.startswith(b"\xef\xbb\xbf"), "LICENSE must not have UTF-8 BOM")
        license_text = license_bytes.decode("utf-8")
        self.assertIn("MIT License", license_text)
        self.assertIn("Permission is hereby granted, free of charge", license_text)

        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(pyproject["project"]["license"]["text"], "MIT")


if __name__ == "__main__":
    unittest.main()
