"""Provider/run configuration: stable constants and parent-process env wiring."""

from __future__ import annotations

import math
import os
import pathlib

from .auth import token_manager

BEDROCK_BASE_URL_TEMPLATE = "https://bedrock-mantle.{region}.api.aws/v1"
BEDROCK_REGION = "us-east-2"
PROVIDER = "openai"
MODEL_ID = "google.gemma-4-31b"
# Models bedrock-mantle serves only under the /openai/v1 route (nemotron uses /v1).
OPENAI_V1_PREFIXES = ("google.gemma-4", "openai.gpt-5", "xai.")
SCAN_TIMEOUT_SECONDS = 300

# Auto --workers sizing, measured 2026-10-26 on a 48 GB / 16-core Mac: 96 workers use
# ~5 cores, and above ~96 Bedrock starts queueing calls (p99 wait 46s at 128) and
# throughput drops. Peak RSS per scan (2026-12-16, MalSkillBench, LLM path against a
# stub endpoint): ~130 MB for a median unit, ~210 MB at p99 (1-3 MB of files),
# ~430 MB for the 12 MB units, ~940 MB for the single 21 MB one. Even the 96 largest
# units of all 12.7k at once total ~21 GB, inside the half of RAM that 256 MB x 96
# workers budgets on that Mac.
WORKER_RAM_BUDGET_BYTES = 256 * 2**20
WORKERS_PER_CPU = 6
MAX_AUTO_WORKERS = 96
# Used when physical RAM can't be read (no os.sysconf on Windows, or a POSIX
# build without SC_PHYS_PAGES): the old fixed default.
FALLBACK_WORKERS = 8
# cgroup v2 limits (Docker, Kubernetes): sysconf and os.cpu_count() report the host,
# not the container. Absent off Linux and outside a limited cgroup.
CGROUP_ROOT = pathlib.Path("/sys/fs/cgroup")

# SkillSpector's own "do not install" verdict == this recommendation string.
MALICIOUS_RECOMMENDATION = "DO_NOT_INSTALL"


def default_workers(use_llm: bool = True) -> int:
    """Scan processes this machine (or container) can run: the tighter of the RAM
    and CPU caps.

    LLM scans mostly wait on the provider, so they run several per CPU. Static-only
    scans are CPU-bound, so they get one per CPU.
    """
    ram = _usable_ram_bytes()
    if ram is None:
        return FALLBACK_WORKERS
    by_ram = ram // 2 // WORKER_RAM_BUDGET_BYTES
    by_cpu = _usable_cpus() * (WORKERS_PER_CPU if use_llm else 1)
    return max(1, min(by_ram, by_cpu, MAX_AUTO_WORKERS))


def _cgroup_fields(name: str) -> list[str]:
    """Whitespace-split contents of a cgroup v2 file, or [] if it can't be read."""
    try:
        return (CGROUP_ROOT / name).read_text().split()
    except (OSError, UnicodeDecodeError):
        return []


def _usable_ram_bytes() -> int | None:
    """Physical RAM, lowered to the cgroup memory limit; None if RAM can't be read."""
    try:
        page_size, pages = os.sysconf("SC_PAGE_SIZE"), os.sysconf("SC_PHYS_PAGES")
    except (AttributeError, ValueError, OSError):
        return None
    if page_size <= 0 or pages <= 0:  # sysconf returns -1 for an unsupported name
        return None
    ram = page_size * pages
    limit = _cgroup_fields("memory.max")  # "<bytes>" or "max"
    if limit and limit[0].isdigit():
        ram = min(ram, int(limit[0]))
    return ram


def _usable_cpus() -> int:
    """CPUs this process may use: its affinity set, lowered to the cgroup CPU quota."""
    if hasattr(os, "process_cpu_count"):  # 3.13+
        cpus = os.process_cpu_count()
    elif hasattr(os, "sched_getaffinity"):
        cpus = len(os.sched_getaffinity(0))
    else:
        cpus = os.cpu_count()
    cpus = cpus or 1
    quota = _cgroup_fields("cpu.max")  # "<quota> <period>" or "max <period>"
    if len(quota) == 2 and quota[0].isdigit() and quota[1].isdigit() and int(quota[1]):
        cpus = min(cpus, max(1, math.ceil(int(quota[0]) / int(quota[1]))))
    return cpus


def bedrock_base_url(region: str, model: str = "") -> str:
    """Bedrock endpoint for ``region`` (keeps the URL in sync with an
    ``AWS_REGION`` override, which also drives the minted token's region).

    An explicit ``BEDROCK_BASE_URL`` env var wins as an escape hatch, for a
    region whose host doesn't follow the ``bedrock-mantle.<region>`` pattern.
    """
    if env := os.environ.get("BEDROCK_BASE_URL"):
        return env
    if model.startswith(OPENAI_V1_PREFIXES):
        return f"https://bedrock-mantle.{region}.api.aws/openai/v1"
    return BEDROCK_BASE_URL_TEMPLATE.format(region=region)


def verifier_base_url(region: str) -> str:
    """Terra endpoint: bedrock-mantle serves it only under ``/openai/v1``, whatever the first-pass model.

    Follows ``BEDROCK_BASE_URL`` like the first pass, moving its ``/v1`` route to ``/openai/v1``; an
    override with any other path is used as it is.
    """
    if env := os.environ.get("BEDROCK_BASE_URL"):
        base = env.rstrip("/")
        if base.endswith("/v1") and not base.endswith("/openai/v1"):
            return base.removesuffix("/v1") + "/openai/v1"
        return env
    return f"https://bedrock-mantle.{region}.api.aws/openai/v1"


def configure_run(no_llm: bool, timeout: float) -> tuple[dict, str, str, str]:
    """Set stable env in the parent (inherited by spawned workers) and return
    ``(worker_cfg, provider, model, region)``.

    Stable, non-secret config (provider/model/base-url) is placed in the parent
    ``os.environ`` so every spawned worker inherits it. The volatile bedrock
    token is NOT set here -- each worker mints its own (see ``scan_worker``) so
    it can't go stale across a multi-hour run.
    """
    # Inherited by spawned workers (new interpreters read these at startup), so
    # SkillSpector/langchain import-time warnings and logs stay out of the bar.
    os.environ.setdefault("PYTHONWARNINGS", "ignore")
    os.environ.setdefault("SKILLSPECTOR_LOG_LEVEL", "ERROR")
    cfg = {"use_llm": not no_llm, "mint_bedrock": False, "region": "", "timeout": timeout}
    if no_llm:
        return cfg, "", "", ""
    if os.environ.get("SKILLSPECTOR_PROVIDER"):
        # Caller already configured a provider; trust their env (inherited).
        cfg["region"] = os.environ.get("AWS_REGION", "")
        return (
            cfg,
            os.environ["SKILLSPECTOR_PROVIDER"],
            os.environ.get("SKILLSPECTOR_MODEL", ""),
            cfg["region"],
        )
    # Default path: OpenAI-compatible Bedrock endpoint with a minted token.
    model = os.environ.get("MODEL_OVERRIDE") or os.environ.get("AGENTGUARD_MODEL_ID", MODEL_ID)
    region = os.environ.get("AWS_REGION") or BEDROCK_REGION
    manager = token_manager(region)
    manager.clear_abort()  # drop any stale abort marker from a previous run
    try:
        manager.token()  # fail fast (wait=False) + warm the shared cache
    except Exception as e:  # noqa: BLE001 - surface a clear, actionable hint
        raise SystemExit(
            f"Failed to mint a Bedrock token ({type(e).__name__}: {e}).\n"
            "Refresh AWS credentials (e.g. `aws sso login`), set an existing "
            "SKILLSPECTOR_PROVIDER + key in the env, or pass --no-llm."
        ) from e
    os.environ["SKILLSPECTOR_PROVIDER"] = PROVIDER
    os.environ["SKILLSPECTOR_MODEL"] = model
    os.environ["OPENAI_BASE_URL"] = bedrock_base_url(region, model)
    # Always set: health.py knows a verifier-aware run by this variable.
    os.environ.setdefault("SKILLSPECTOR_EXA_VERIFIER_BASE_URL", verifier_base_url(region))
    cfg.update(mint_bedrock=True, region=region)
    return cfg, PROVIDER, model, region
