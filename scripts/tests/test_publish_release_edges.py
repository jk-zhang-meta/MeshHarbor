#!/usr/bin/env python3
"""Unit tests for publish-release-edges.py Direct-to-Shield offset resync & chunk capping."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import urllib.error


def _load_module():
    script_path = Path(__file__).resolve().parents[1] / "publish-release-edges.py"
    spec = importlib.util.spec_from_file_location("publish_release_edges", script_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FakeResp:
    def __init__(self, body: bytes, headers: dict[str, str] | None = None, status: int = 200):
        self._body = body
        self.headers = headers or {}
        self.status = status

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class DirectUploadResyncTests(unittest.TestCase):
    def test_oserror_after_shield_committed_chunk_resyncs_offset_without_stale_resend(self):
        mod = _load_module()
        payload = b"A" * (128 * 1024) + b"B" * (64 * 1024)
        sha = hashlib.sha256(payload).hexdigest()

        with tempfile.TemporaryDirectory() as tmp:
            fp = Path(tmp) / "artifact.bin"
            fp.write_bytes(payload)

            # Cap to 64 KiB even though server authorizes 16 MiB
            client = mod.PersonalWebAdminClient("https://example.test", max_chunk_size=64 * 1024)
            client.init_upload = mock.MagicMock(
                return_value={
                    "upload_id": "up-1",
                    "upload_url": "https://shield.example.test/uploads/up-1?token=t1",
                    "chunk_size": 16 * 1024 * 1024,
                }
            )
            client.renew_upload = mock.MagicMock(
                return_value={"upload_url": "https://shield.example.test/uploads/up-1?token=t2"}
            )

            seen_patches: list[tuple[int, int]] = []
            shield_offset = {"val": 0}
            timed_out_once = {"done": False}

            def fake_urlopen(req, timeout=None):
                method = req.get_method()
                if method == "PATCH":
                    off = int(req.headers["Upload-offset"])
                    length = len(req.data)
                    seen_patches.append((off, length))
                    # Simulate Shield committing chunk 1 (64 KiB -> 128 KiB), then response timing out
                    if off == 64 * 1024 and not timed_out_once["done"]:
                        timed_out_once["done"] = True
                        shield_offset["val"] = off + length
                        raise TimeoutError("simulated response timeout after Shield commit")
                    self.assertEqual(off, shield_offset["val"], "must never re-send stale offset after resync!")
                    shield_offset["val"] = off + length
                    return _FakeResp(
                        json.dumps({"offset": shield_offset["val"]}).encode("utf-8"),
                        {"Upload-Offset": str(shield_offset["val"])},
                    )
                if method == "GET":
                    # Simulate expired token on first GET probe to also cover 403 renew path
                    if "token=t1" in req.full_url:
                        raise urllib.error.HTTPError(
                            req.full_url, 403, "Forbidden", {}, io.BytesIO(b'{"error":"expired"}')
                        )
                    return _FakeResp(
                        json.dumps({"offset": shield_offset["val"]}).encode("utf-8"),
                        {"Upload-Offset": str(shield_offset["val"])},
                    )
                if method == "POST" and req.full_url.endswith("/complete"):
                    self.assertEqual(shield_offset["val"], len(payload))
                    return _FakeResp(
                        json.dumps({"data": {"sha256": sha, "size": len(payload)}}).encode("utf-8")
                    )
                raise AssertionError(f"unexpected request {method} {req.full_url}")

            with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen), mock.patch("time.sleep"):
                res = client.direct_upload_file(
                    local_path=fp,
                    sha256_hex=sha,
                    size_bytes=len(payload),
                    init_payload={"namespace": "meshharbor-releases"},
                )

            self.assertEqual(res["sha256"], sha)
            # Chunk sizes capped to 64 KiB (3 chunks total, ZERO duplicate stale PATCH!)
            self.assertEqual(seen_patches, [(0, 65536), (65536, 65536), (131072, 65536)])
            client.renew_upload.assert_called_once_with("up-1")


if __name__ == "__main__":
    unittest.main()
