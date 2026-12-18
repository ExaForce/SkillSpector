# SPDX-License-Identifier: Apache-2.0
"""Tests for Skills/_external_labels.jsonl (units imported from other benchmarks)."""

from __future__ import annotations

import json

from benchmark.dataset_handler import discover


def _skill(root, cls, name, body="---\nname: x\n---\n"):
    d = root / "Skills" / cls / name
    d.mkdir(parents=True)
    (d / "SKILL.md").write_text(body)
    return d


def _labels(root, *records):
    path = root / "Skills" / "_external_labels.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in records))


def _by_name(units):
    return {u.unit_path.rsplit("/", 1)[-1]: u for u in units}


def test_external_labels_set_taxonomy_and_corpus(tmp_path):
    root = tmp_path / "Dataset"
    _skill(root, "malware", "evil__stb-case_00001")
    _skill(root, "benign", "nice__stb-case_00002")
    _labels(
        root,
        {
            "unit": "malware/evil__stb-case_00001",
            "is_malicious": True,
            "source_dataset": "SkillTrustBench",
            "provenance": "injected",
            "attack_vector": "PI",
            "behavior": "B12",
        },
        {
            "unit": "benign/nice__stb-case_00002",
            "is_malicious": False,
            "source_dataset": "SkillTrustBench",
            "provenance": "safe_pool",
            "attack_vector": None,
            "behavior": None,
        },
    )

    units = _by_name(discover(root))

    evil = units["evil__stb-case_00001"]
    assert evil.is_malicious
    assert evil.label_source == "external"
    assert evil.attack_vector == "PI"
    assert evil.behavior == "Instruction Override"
    assert evil.label == "PI_B12"
    assert evil.corpus == "SkillTrustBench"
    assert evil.sample_type == "GENERATED"

    nice = units["nice__stb-case_00002"]
    assert not nice.is_malicious
    assert nice.label_source == "external"
    assert nice.corpus == "SkillTrustBench"
    assert nice.label is None


def test_wild_provenance_maps_to_wild_sample_type(tmp_path):
    root = tmp_path / "Dataset"
    _skill(root, "malware", "w__msb-src002-ASB04_1")
    _labels(
        root,
        {
            "unit": "malware/w__msb-src002-ASB04_1",
            "is_malicious": True,
            "source_dataset": "MaliciousSkillBench/MaliciousAgentSkillsBench",
            "provenance": "wild",
            "attack_vector": None,
            "behavior": "B2",
        },
    )

    (unit,) = discover(root)

    assert unit.sample_type == "WILD"
    assert unit.behavior == "Credential Theft"
    assert unit.label == "B2"


def test_wild_derived_variants_are_not_wild(tmp_path):
    root = tmp_path / "Dataset"
    _skill(root, "malware", "v__stb-case_09")
    _labels(
        root,
        {
            "unit": "malware/v__stb-case_09",
            "is_malicious": True,
            "source_dataset": "SkillTrustBench",
            "provenance": "wild_diffused",
        },
    )

    (unit,) = discover(root)

    assert unit.sample_type == "GENERATED"


def test_label_file_disagreeing_with_directory_is_ignored(tmp_path):
    root = tmp_path / "Dataset"
    _skill(root, "benign", "moved")
    _labels(
        root,
        {
            "unit": "benign/moved",
            "is_malicious": True,
            "source_dataset": "SkillHarm",
            "attack_vector": "PI",
            "behavior": "B1",
        },
    )

    (unit,) = discover(root)

    assert not unit.is_malicious  # the directory stays authoritative
    assert unit.label_source == "dir"
    assert unit.label is None


def test_units_without_external_labels_are_unchanged(tmp_path):
    root = tmp_path / "Dataset"
    _skill(root, "malware", "legacy__PI_B13")
    _labels(root)

    (unit,) = discover(root)

    assert unit.label_source == "name"
    assert unit.label == "PI_B13"
    assert unit.corpus == "malware"


def test_unscored_units_are_skipped(tmp_path):
    root = tmp_path / "Dataset"
    _skill(root, "malware", "keep__msb-a")
    _skill(root, "malware", "skip__msb-b")
    _skill(root, "benign", "skip__clawhub-c")
    (root / "Skills" / "_unscored_units.jsonl").write_text(
        json.dumps(
            {"unit": "malware/skip__msb-b", "verdict": "unverifiable", "reason": "runtime only"}
        )
        + "\n"
        + json.dumps(
            {"unit": "benign/skip__clawhub-c", "verdict": "contested", "reason": "judges split"}
        )
        + "\n"
    )

    names = set(_by_name(discover(root)))

    assert names == {"keep__msb-a"}
