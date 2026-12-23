# SPDX-License-Identifier: Apache-2.0
"""Tests for the machine-sized --workers default."""

from __future__ import annotations

import os

import pytest

from benchmark import config


@pytest.fixture(autouse=True)
def _no_cgroup(monkeypatch, tmp_path):
    """Keep the host's own cgroup files (on a Linux runner) out of every test."""
    monkeypatch.setattr(config, "CGROUP_ROOT", tmp_path)


def _machine(monkeypatch, ram_gib: int, cpus: int | None) -> None:
    sizes = {"SC_PAGE_SIZE": 4096, "SC_PHYS_PAGES": ram_gib * 2**30 // 4096}
    monkeypatch.setattr(config.os, "sysconf", sizes.__getitem__)
    monkeypatch.setattr(config.os, "cpu_count", lambda: cpus)
    monkeypatch.setattr(config.os, "process_cpu_count", lambda: cpus, raising=False)


def _cgroup(name: str, value: str) -> None:
    (config.CGROUP_ROOT / name).write_text(value + "\n")


def test_default_workers_is_capped_on_a_large_machine(monkeypatch):
    _machine(monkeypatch, ram_gib=48, cpus=16)
    assert config.default_workers() == config.MAX_AUTO_WORKERS


def test_default_workers_is_ram_bound_on_a_small_machine(monkeypatch):
    _machine(monkeypatch, ram_gib=8, cpus=16)
    assert config.default_workers() == 8 * 2**30 // 2 // config.WORKER_RAM_BUDGET_BYTES


def test_default_workers_is_cpu_bound_with_few_cores(monkeypatch):
    _machine(monkeypatch, ram_gib=64, cpus=2)
    assert config.default_workers() == 2 * config.WORKERS_PER_CPU


def test_default_workers_is_one_per_cpu_without_llm(monkeypatch):
    _machine(monkeypatch, ram_gib=48, cpus=16)
    assert config.default_workers(use_llm=False) == 16


def test_default_workers_treats_unknown_cpu_count_as_one(monkeypatch):
    _machine(monkeypatch, ram_gib=48, cpus=None)
    assert config.default_workers() == config.WORKERS_PER_CPU


def test_default_workers_falls_back_without_sysconf(monkeypatch):
    monkeypatch.delattr(config.os, "sysconf")  # Windows
    assert config.default_workers() == config.FALLBACK_WORKERS


def test_default_workers_falls_back_when_ram_is_unreadable(monkeypatch):
    def missing(name):
        raise ValueError(f"unrecognized configuration name: {name}")

    monkeypatch.setattr(config.os, "sysconf", missing)
    assert config.default_workers() == config.FALLBACK_WORKERS


def test_default_workers_falls_back_when_sysconf_returns_minus_one(monkeypatch):
    monkeypatch.setattr(config.os, "sysconf", lambda name: -1)
    assert config.default_workers() == config.FALLBACK_WORKERS


def test_default_workers_respects_a_container_memory_limit(monkeypatch):
    # A 4 GB pod on a 256 GB host: sysconf reports the host, cgroup the pod.
    _machine(monkeypatch, ram_gib=256, cpus=64)
    _cgroup("memory.max", str(4 * 2**30))
    assert config.default_workers() == 4 * 2**30 // 2 // config.WORKER_RAM_BUDGET_BYTES


def test_default_workers_respects_a_container_cpu_quota(monkeypatch):
    # docker --cpus=2 / a Kubernetes CPU limit is a CFS quota, which neither
    # os.cpu_count() nor os.process_cpu_count() reports.
    _machine(monkeypatch, ram_gib=256, cpus=64)
    _cgroup("cpu.max", "200000 100000")
    assert config.default_workers() == 2 * config.WORKERS_PER_CPU
    assert config.default_workers(use_llm=False) == 2


def test_default_workers_rounds_a_fractional_cpu_quota_up(monkeypatch):
    _machine(monkeypatch, ram_gib=256, cpus=64)
    _cgroup("cpu.max", "50000 100000")
    assert config.default_workers(use_llm=False) == 1


def test_default_workers_ignores_unlimited_cgroup_values(monkeypatch):
    _machine(monkeypatch, ram_gib=48, cpus=16)
    _cgroup("memory.max", "max")
    _cgroup("cpu.max", "max 100000")
    assert config.default_workers(use_llm=False) == 16
    assert config.default_workers() == config.MAX_AUTO_WORKERS


def test_default_workers_uses_host_ram_when_the_limit_is_larger(monkeypatch):
    _machine(monkeypatch, ram_gib=8, cpus=16)
    _cgroup("memory.max", str(64 * 2**30))
    assert config.default_workers() == 8 * 2**30 // 2 // config.WORKER_RAM_BUDGET_BYTES


def test_default_workers_uses_the_cpus_this_process_may_run_on(monkeypatch):
    # taskset / a cpuset pins the process to fewer CPUs than the host has.
    _machine(monkeypatch, ram_gib=256, cpus=64)
    monkeypatch.setattr(config.os, "process_cpu_count", lambda: 2, raising=False)
    monkeypatch.setattr(config.os, "sched_getaffinity", lambda pid: {0, 1}, raising=False)
    assert config.default_workers(use_llm=False) == 2


def test_base_url_by_model(monkeypatch):
    monkeypatch.delenv("BEDROCK_BASE_URL", raising=False)
    assert config.bedrock_base_url("us-east-1", "google.gemma-4-31b").endswith("/openai/v1")
    assert config.bedrock_base_url("us-east-1", "openai.gpt-5.6").endswith("/openai/v1")
    nemo = config.bedrock_base_url("us-east-1", "nvidia.nemotron-super-3-120b")
    assert nemo == "https://bedrock-mantle.us-east-1.api.aws/v1"
    assert config.bedrock_base_url("us-east-1") == nemo
    monkeypatch.setenv("BEDROCK_BASE_URL", "https://x/y")
    assert config.bedrock_base_url("us-east-1", "google.gemma-4-31b") == "https://x/y"


def test_default_model_is_gemma():
    assert config.MODEL_ID == "google.gemma-4-31b"


def test_configure_run_sets_verifier_url_and_model_url(monkeypatch):
    class _M:
        def clear_abort(self):
            pass

        def token(self):
            return "t"

    for k in ("SKILLSPECTOR_PROVIDER", "MODEL_OVERRIDE", "AGENTGUARD_MODEL_ID", "BEDROCK_BASE_URL"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.delenv("SKILLSPECTOR_EXA_VERIFIER_BASE_URL", raising=False)
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setattr(config, "token_manager", lambda region: _M())
    for k in ("SKILLSPECTOR_PROVIDER", "SKILLSPECTOR_MODEL", "OPENAI_BASE_URL"):
        monkeypatch.setenv(k, "x")
        monkeypatch.delenv(k)
    _, _, model, _ = config.configure_run(False, 10.0)
    try:
        assert model == "google.gemma-4-31b"
        assert os.environ["OPENAI_BASE_URL"].endswith("/openai/v1")
        assert os.environ["SKILLSPECTOR_EXA_VERIFIER_BASE_URL"] == (
            "https://bedrock-mantle.us-east-1.api.aws/openai/v1"
        )
    finally:
        for k in ("SKILLSPECTOR_PROVIDER", "SKILLSPECTOR_MODEL", "OPENAI_BASE_URL",
                  "SKILLSPECTOR_EXA_VERIFIER_BASE_URL"):  # fmt: skip
            os.environ.pop(k, None)


@pytest.mark.parametrize(
    ("override", "expected"),
    [
        (None, "https://bedrock-mantle.us-east-1.api.aws/openai/v1"),
        ("https://mantle.example/v1", "https://mantle.example/openai/v1"),
        ("https://mantle.example/v1/", "https://mantle.example/openai/v1"),
        ("https://mantle.example/openai/v1", "https://mantle.example/openai/v1"),
        ("https://proxy.example/custom", "https://proxy.example/custom"),
    ],
)
def test_verifier_url_follows_bedrock_base_url(monkeypatch, override, expected):
    monkeypatch.delenv("BEDROCK_BASE_URL", raising=False)
    if override:
        monkeypatch.setenv("BEDROCK_BASE_URL", override)
    assert config.verifier_base_url("us-east-1") == expected
