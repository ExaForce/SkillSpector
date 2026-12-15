# SPDX-License-Identifier: Apache-2.0
"""Tests for the machine-sized --workers default."""

from __future__ import annotations

from benchmark import config


def _machine(monkeypatch, ram_gib: int, cpus: int) -> None:
    sizes = {"SC_PAGE_SIZE": 4096, "SC_PHYS_PAGES": ram_gib * 2**30 // 4096}
    monkeypatch.setattr(config.os, "sysconf", sizes.__getitem__)
    monkeypatch.setattr(config.os, "cpu_count", lambda: cpus)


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
