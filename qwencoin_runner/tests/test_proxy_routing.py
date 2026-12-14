"""Offline proxy regressions. Only local loopback, synthetic credentials, mocked upstream."""
import http.client
import json
import time
from unittest.mock import Mock, patch

import pytest

from qwencoin_runner import proxy as p

MODEL = p.DEFAULT_CATALOG[0]["id"]
OFFLINE = p.DEFAULT_CATALOG[1]["id"]
KEY = "hs_trial_local_fixture"
CHAT = {"model": "auto", "messages": [{"role": "user", "content": "ping"}]}


@pytest.fixture
def server(monkeypatch):
    for key in ("OPENROUTER_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "HOLOSOL_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    engine = p.UniversalDesktopProxyServer(port=0, upstream_url=p.DEFAULT_UPSTREAM, local_enabled=False, quiet=True)
    engine._upstream_state.update({
        "checked_at": time.monotonic(), "models": [{"id": MODEL, "live_workers": 1}],
        "default_model": MODEL, "reachable": True, "live_workers": 1,
    })
    monkeypatch.setattr(engine, "refresh_upstream_state", lambda force=False: engine._upstream_state)
    engine.start(background=True)
    try:
        yield engine
    finally:
        engine.stop()


def call(engine, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", engine.bound_port, timeout=3)
    try:
        conn.request("GET" if body is None else "POST", path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def test_key_and_endpoint_aliases(server):
    for base in ("/api/v1", "/openrouter/v1"):
        status, body = call(server, base + "/key", headers={"Authorization": "Bearer " + KEY})
        assert status == 200 and KEY.encode() not in body
        key = json.loads(body)["data"]
        assert key["holosol_key_detected"] and not key["verified"]
        assert key["rate_limit"] is None and key["usage"] is None
        status, body = call(server, base + "/models")
        models = json.loads(body)["data"]
        assert {m["id"] for m in models} == {MODEL, "aichat/auto", "openrouter/auto"}
        assert models[0]["pricing"]["request"] == "0.0001"
        status, body = call(server, base + "/models/qwen3:4b/endpoints")
        endpoints = json.loads(body)["data"]["endpoints"]
        assert len(endpoints) == 1 and endpoints[0]["status"] == -1
        assert endpoints[0]["model_id"] == OFFLINE
        status, body = call(server, base + "/endpoints")
        assert len(json.loads(body)["data"]["endpoints"]) == len(p.DEFAULT_CATALOG)
        status, body = call(server, base + "/provider-models")
        assert [m["id"] for m in json.loads(body)["data"]] == [MODEL]
    status, body = call(server, "/v1/models?include_offline=1")
    assert any(m["id"] == OFFLINE and not m["available"] for m in json.loads(body)["data"])


def test_unknown_and_unavailable_never_substitute_or_charge(server):
    with patch.object(server, "_post_chat_once") as post:
        for requested, expected in [("gpt-unknown", 404), ("qwen3:4b", 503), (OFFLINE, 503)]:
            status, _ = call(server, "/api/v1/chat/completions", json.dumps(dict(CHAT, model=requested)),
                             {"Authorization": "Bearer " + KEY})
            assert status == expected
        server._upstream_state.update(models=[], default_model="", live_workers=0)
        assert call(server, "/v1/chat/completions", json.dumps(CHAT))[0] == 503
        assert json.loads(call(server, "/api/ps")[1])["models"] == []
        post.assert_not_called()


def test_paid_header_precedence_and_no_retry(server, monkeypatch):
    with patch.object(server, "_post_chat_once", return_value=(False, 402, None, None, KEY)) as post:
        for header in ("X-Holosol-Session", "x-api-key", "Authorization", "X-OpenRouter-Key", "env"):
            if header == "env":
                monkeypatch.setenv("HOLOSOL_API_KEY", KEY)
            headers = {} if header == "env" else {header: "Bearer " + KEY if header == "Authorization" else KEY}
            status, body = call(server, "/v1/chat/completions", json.dumps(CHAT), headers)
            assert status == 402 and KEY.encode() not in body
            url, _, sent = post.call_args.args
            assert url == "https://aichat.fyi/v1/chat/completions"
            assert sent["X-Holosol-Session"] == KEY
            assert "Authorization" not in sent and "X-Qwencoin-Work" not in sent
            post.assert_called_once()
            post.reset_mock()
        server.upstream_url = "https://aichat.fyi.example.test"
        status, body = call(server, "/v1/chat/completions", json.dumps(CHAT), {"x-api-key": KEY})
        assert status == 400 and KEY.encode() not in body
        post.assert_not_called()
        with patch.object(server, "_fetch_pow_challenge", return_value={"challenge": "test", "bits": 1}):
            call(server, "/v1/chat/completions", json.dumps(CHAT))
            assert "X-Holosol-Session" not in post.call_args.args[2]


def test_local_binary_media_and_missing_backend(server, monkeypatch):
    payload = b"--test\r\ncontent\x00\xab\r\n--test--"
    headers = {"Content-Type": "multipart/form-data; boundary=test", "Authorization": "Bearer " + KEY}
    assert call(server, "/v1/audio/transcriptions", payload, headers)[0] == 501
    monkeypatch.setattr(server, "detect_local_backend", lambda *args, **kwargs: {
        "url": "http://127.0.0.1:8080", "kind": "local_llama",
    })
    for op in ("embeddings", "images/generations", "audio/speech", "audio/transcriptions", "audio/translations"):
        conn = Mock()
        conn.getresponse.return_value.status = 200
        conn.getresponse.return_value.getheader.return_value = "audio/wav"
        conn.getresponse.return_value.read.side_effect = [b"\x00\xaf", b""]
        with patch.object(p, "_http_open", return_value=(conn, "/v1/" + op)) as opened:
            status, received = call(server, "/openrouter/v1/" + op, payload, headers)
        assert status == 200 and received == b"\x00\xaf"
        opened.assert_called_once_with("http://127.0.0.1:8080/v1/" + op)
        assert conn.request.call_args.kwargs["body"] == payload
        assert conn.request.call_args.kwargs["headers"]["Content-Type"] == headers["Content-Type"]
        assert KEY not in str(conn.request.call_args)


def test_consent_discovery_and_post_are_request_local(server, monkeypatch):
    monkeypatch.setattr(server, "refresh_upstream_state", p.UniversalDesktopProxyServer.refresh_upstream_state.__get__(server))
    server._upstream_state["checked_at"] = 0.0
    supported = True

    def discovery(url, timeout):
        if url.endswith("/health"):
            return True, 200, {"pool": {"ws_workers": 3, "routable_workers": 0, "routable_workers_with_consent": 1}}
        assert "/v1/models" in url
        scope = url.endswith("?community=1") and supported
        return True, 200, {"community": scope, "data": [
            {"id": MODEL, "requires_community_consent": True, "live_workers": 1, "recommended": True}
        ]}

    monkeypatch.setattr(p, "_get_json_quick", discovery)
    with patch.object(server, "_post_chat_once", return_value=(False, 402, None, None, "fixture")) as post:
        for suffix, allowed in [("?community=1", True), ("", False), ("?community=true", True),
                                ("?community=1&community=", False), ("", False)]:
            status, body = call(server, "/v1/models" + suffix)
            listing = json.loads(body)
            assert status == 200 and listing["community"] is allowed
            assert bool(listing["data"]) is allowed
            assert server._upstream_state["live_workers"] == 0 or suffix == "?community=1"
        for value in [True, "true", 1, False, None]:
            payload = {**CHAT, "community": value}
            status, _ = call(server, "/v1/chat/completions", json.dumps(payload), {"x-api-key": KEY})
            if value is True:
                assert status == 402 and post.call_args.args[1]["community"] is True
                assert post.call_args.args[1]["chat_template_kwargs"] == {"enable_thinking": False}
                post.reset_mock()
            else:
                assert status == 503
                post.assert_not_called()
        supported = False
        status, _ = call(server, "/v1/chat/completions", json.dumps({**CHAT, "community": True}), {"x-api-key": KEY})
        assert status == 503
        post.assert_not_called()


def test_explicit_thinking_does_not_change_consent_model_or_temperature(server):
    with patch.object(server, "_post_chat_once", return_value=(False, 402, None, None, "fixture")) as post:
        for extra, expected in [
            ({"chat_template_kwargs": {"enable_thinking": True, "ignored": 1}}, True),
            ({"reasoning_effort": "high"}, True), ({"enable_thinking": False}, False), ({}, False),
        ]:
            status, _ = call(server, "/v1/chat/completions", json.dumps({**CHAT, "temperature": 0.3, **extra}), {"x-api-key": KEY})
            assert status == 402
            _, payload, _ = post.call_args.args
            assert payload["chat_template_kwargs"] == {"enable_thinking": expected}
            assert payload["temperature"] == 0.3 and payload["model"] == MODEL
            assert "community" not in payload
