#!/usr/bin/env python3
"""Unit tests for dynamic L1 fee estimation (`tools/net.py:dynamic_fee_rate`)
and persistent RunPod volume wiring (`tools/runpod.py:asks` + `script`).
"""
from __future__ import annotations

import base64
import os
import sys
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import net  # noqa: E402
import runpod  # noqa: E402


def test_dynamic_fee_rate() -> None:
    # 1. Explicit env override QWG_FEE_RATE wins immediately without calling RPC
    with mock.patch.dict(os.environ, {"QWG_FEE_RATE": "14"}, clear=False):
        with mock.patch.object(net, "cli", side_effect=AssertionError("should not call cli")):
            assert net.dynamic_fee_rate(1) == 14

    # 2. Fractional env override rounds up via ceil
    with mock.patch.dict(os.environ, {"QWG_FEE_RATE": "10.2"}, clear=False):
        assert net.dynamic_fee_rate(1) == 11

    # 3. Uses max(floor, ceil(mempoolminfee), ceil(estimatesmartfee))
    def fake_cli(i, *args, **kwargs):
        if args[0] == "getmempoolinfo":
            return {"mempoolminfee": 0.00010, "minrelaytxfee": 0.00001}  # 10 sat/vB
        if args[0] == "estimatesmartfee":
            return {"feerate": 0.000125}  # 12.5 -> 13 sat/vB
        return {}

    env_clean = {k: v for k, v in os.environ.items() if k != "QWG_FEE_RATE"}
    with mock.patch.dict(os.environ, env_clean, clear=True):
        with mock.patch.object(net, "cli", side_effect=fake_cli):
            assert net.dynamic_fee_rate(1) == 13

    # 4. Falls back cleanly to floor=2 when RPC unavailable
    with mock.patch.dict(os.environ, env_clean, clear=True):
        with mock.patch.object(net, "cli", side_effect=RuntimeError("node starting")):
            assert net.dynamic_fee_rate(1) == 2
            assert net.dynamic_fee_rate(1, floor=5) == 5


def test_runpod_persistent_volume() -> None:
    with mock.patch.object(runpod, "tunnel", return_value=("", "")), \
            mock.patch.object(runpod, "NETWORK_VOLUME_ID", ""), mock.patch.dict(os.environ, {}, clear=True):
        # Default enables 50 GB volume mounted at /workspace and persists run dir to /workspace/qwencoin-run
        reqs = runpod.asks("staccs/qwencoin", "bc1qtest", volume_gb=50, volume_mount="/workspace")
        assert reqs, "Expected non-empty asks list"
        _, body = reqs[0]
        assert body["mounts"] == {"persistent": {"size": 50, "path": "/workspace"}}
        assert body["ports"] == ["8733/tcp", "8080/http"]
        b64_tok = body["cmd"][0].split()[1]
        decoded = base64.b64decode(b64_tok).decode("utf-8")
        assert "DATA_DIR=/workspace/qwencoin-run" in decoded
        assert 'export QWEN_RUN="$DATA_DIR"' in decoded
        assert 'ln -sfn "$DATA_DIR" /qwencoin/run' in decoded

        # Explicit networkVolumeId attaches cleanly
        reqs_nv = runpod.asks("staccs/qwencoin", "bc1qtest", volume_gb=0, volume_mount="/workspace", network_volume_id="nv_abc123")
        _, body_nv = reqs_nv[0]
        assert body_nv["mounts"] == {"network": [{"volumeId": "nv_abc123", "path": "/workspace"}]}
        assert "DATA_DIR=/workspace/qwencoin-run" in base64.b64decode(body_nv["cmd"][0].split()[1]).decode()

        # Disabling volume falls back to /qwencoin/run
        reqs_ephem = runpod.asks("staccs/qwencoin", "bc1qtest", volume_gb=0, network_volume_id="")
        _, body_ep = reqs_ephem[0]
        assert "mounts" not in body_ep
        b64_ep = body_ep["cmd"][0].split()[1]
        decoded_ep = base64.b64decode(b64_ep).decode("utf-8")
        assert "DATA_DIR=/qwencoin/run" in decoded_ep


if __name__ == "__main__":
    test_dynamic_fee_rate()
    test_runpod_persistent_volume()
    print("ALL_FEE_AND_RUNPOD_TESTS_PASSED")
