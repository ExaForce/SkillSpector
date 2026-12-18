import hashlib
import json
import pathlib
from types import SimpleNamespace

import pytest

from skillspector.exaforce import _verifier
from skillspector.models import Finding

OFFLINE_PROMPT = pathlib.Path(__file__).resolve().parents[2] / (
    "benchmark/results__do_not_track/model-swap/verifier/prompt.md"
)


class FakeClient:
    def __init__(self, content=None, exc=None):
        self.calls = []
        self._content = content
        self._exc = exc
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, **kw):
        self.calls.append(kw)
        if self._exc is not None:
            raise self._exc
        return SimpleNamespace(
            choices=[SimpleNamespace(message=SimpleNamespace(content=self._content))],
            usage=SimpleNamespace(prompt_tokens=11, completion_tokens=7),
        )


def _skill(tmp_path):
    (tmp_path / "SKILL.md").write_text("one\ntwo\nthree\nfour\n")
    return tmp_path


def _findings(n=3):
    return [
        Finding(rule_id="EXA-CH1", message="m", file="SKILL.md", start_line=i)
        for i in range(1, n + 1)
    ]


def test_package_text_order_and_drops(tmp_path):
    (tmp_path / "b.py").write_text("print(1)\n")
    (tmp_path / "a.md").write_text("doc\n")
    (tmp_path / "SKILL.md").write_text("skill\n")
    (tmp_path / "x.xsd").write_text("<xsd/>")
    (tmp_path / "bin.dat").write_bytes(b"ab\0cd")
    text, dropped = _verifier.package_text(tmp_path)
    assert text.index('path="SKILL.md"') < text.index('path="a.md"') < text.index('path="b.py"')
    assert dropped == ["bin.dat", "x.xsd"]


def test_package_text_char_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(_verifier, "CHAR_CAP", 100)
    (tmp_path / "SKILL.md").write_text("s\n")
    (tmp_path / "big.txt").write_text("x" * 200)
    (tmp_path / "z.py").write_text("ok\n")
    text, dropped = _verifier.package_text(tmp_path)
    assert dropped == ["big.txt"]
    assert 'path="z.py"' in text


def test_package_text_single_file_root(tmp_path):
    f = tmp_path / "SKILL.md"
    f.write_text("hello\n")
    text, dropped = _verifier.package_text(f)
    assert text == '<file path="SKILL.md">\nhello\n\n</file>\n'
    assert dropped == []


def test_findings_text_hides_scanner_judgement(tmp_path):
    root = _skill(tmp_path)
    f = Finding(
        rule_id="EXA-CH1",
        message="EXPLAIN-ME",
        severity="HIGH",
        confidence=0.9,
        file="SKILL.md",
        start_line=3,
    )
    out = _verifier.findings_text([f], root)
    assert "[1] EXA-CH1" in out
    assert "SKILL.md:3" in out
    assert "    > three" in out
    for bad in ("EXPLAIN-ME", "HIGH", "0.9"):
        assert bad not in out


def test_verify_maps_ids_to_finding_ids(tmp_path):
    root = _skill(tmp_path)
    fs = _findings(3)
    content = json.dumps(
        {
            "false_positives": [
                {"id": 2, "reason": "first"},
                {"id": 2, "reason": "second"},
                {"id": 9, "reason": "x"},
            ]
        }
    )
    res = _verifier.verify(fs, root, client=FakeClient(content))
    assert res.status == "ok"
    assert res.false_positives == {fs[1].finding_id: "first"}
    assert (res.prompt_tokens, res.completion_tokens) == (11, 7)


def test_verify_sends_prompt_and_schema(tmp_path):
    root = _skill(tmp_path)
    cl = FakeClient(json.dumps({"false_positives": []}))
    _verifier.verify(_findings(1), root, client=cl)
    kw = cl.calls[0]
    assert kw["model"] == "openai.gpt-5.6-terra"
    assert kw["messages"][0] == {"role": "system", "content": _verifier.PROMPT}
    assert kw["response_format"]["json_schema"]["strict"] is True
    assert "temperature" not in kw


def test_verify_error_keeps_everything(tmp_path):
    res = _verifier.verify(
        _findings(),
        _skill(tmp_path),
        client=FakeClient(exc=RuntimeError("context_length_exceeded")),
    )
    assert res.status == "error"
    assert res.false_positives == {}
    assert "context_length_exceeded" in res.error


def test_verify_refusal_is_final(tmp_path):
    cl = FakeClient(exc=RuntimeError("blocked by cyber_policy"))
    res = _verifier.verify(_findings(), _skill(tmp_path), client=cl)
    assert res.status == "refused"
    assert res.false_positives == {}
    assert len(cl.calls) == 1


def test_verify_malformed_json_keeps_everything(tmp_path):
    res = _verifier.verify(_findings(), _skill(tmp_path), client=FakeClient("not json"))
    assert res.status == "error"
    assert res.false_positives == {}


def test_enabled_default_on(monkeypatch):
    monkeypatch.delenv(_verifier.ENV_VAR, raising=False)
    assert _verifier.enabled() is True
    monkeypatch.setenv(_verifier.ENV_VAR, " OFF ")
    assert _verifier.enabled() is False


def test_prompt_is_v3_verbatim():
    if not OFFLINE_PROMPT.exists():
        pytest.skip("offline prompt not present")
    assert (
        hashlib.sha256(_verifier.PROMPT.encode()).hexdigest()
        == hashlib.sha256(OFFLINE_PROMPT.read_bytes()).hexdigest()
    )
