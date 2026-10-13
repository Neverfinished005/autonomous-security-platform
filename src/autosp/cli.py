"""Command line: `python -m autosp run --sarif F --repo R --tenant UUID --project P --assessment A`.

The model provider is supplied as an import path to a factory `(stage: str) -> ModelClient`
(`--model-factory package.module:function`), so no provider is hard-coded here (D-003). The
database comes from AUTOSP_DATABASE_URL. GitHub delivery is optional (--github-repo plus
AUTOSP_GITHUB_TOKEN holding a short-lived installation token).
"""

from __future__ import annotations

import argparse
import importlib
import os
import sys
import uuid
from collections.abc import Callable, Sequence
from datetime import datetime
from pathlib import Path

from autosp import envfile
from autosp.agents.model_client import ModelClient
from autosp.cost import load_prices
from autosp.cost_report import build_report as build_cost_report
from autosp.cost_report import write_report as write_cost_report
from autosp.export import export_assessment
from autosp.github.client import GitHubClient
from autosp.pipeline import (
    PipelineConfig,
    PipelineDeps,
    ScopeError,
    run_pipeline,
    run_pipeline_osv,
)


def load_factory(spec: str) -> Callable[[str], ModelClient]:
    module_name, sep, attr = spec.partition(":")
    if not sep or not module_name or not attr:
        raise ValueError("--model-factory must look like package.module:function")
    factory = getattr(importlib.import_module(module_name), attr)
    if not callable(factory):
        raise ValueError(f"{spec} is not callable")
    return factory  # type: ignore[no-any-return]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="autosp")
    sub = p.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run", help="remediate findings from one SARIF report")
    src = r.add_mutually_exclusive_group(required=True)
    src.add_argument("--sarif", type=Path, help="SARIF from a code scanner")
    src.add_argument(
        "--osv", type=Path, help="osv-scanner JSON (dependency findings; add SCA to --cwes)"
    )
    r.add_argument("--repo", type=Path, required=True)
    r.add_argument("--tenant", type=uuid.UUID, required=True)
    r.add_argument("--project", required=True)
    r.add_argument("--assessment", required=True)
    r.add_argument("--authorization", required=True, help="scope/authorization record id")
    r.add_argument("--paths", default="*", help="comma-separated authorized path globs")
    r.add_argument("--cwes", default="CWE-89", help="comma-separated classes to remediate")
    r.add_argument("--model-factory", required=True)
    r.add_argument("--artifacts", type=Path, default=Path("artifacts"))
    r.add_argument("--max-cost-usd", type=float, default=25.0)
    r.add_argument("--github-repo")
    r.add_argument("--base-branch", default="main")
    e = sub.add_parser("export", help="export one assessment with its audit trail")
    e.add_argument("--tenant", type=uuid.UUID, required=True)
    e.add_argument("--assessment", required=True)
    e.add_argument("--out", type=Path, required=True)
    c = sub.add_parser("costs", help="cost report across runs")
    c.add_argument("--tenant", type=uuid.UUID, required=True)
    c.add_argument("--since", type=datetime.fromisoformat)
    c.add_argument("--out", type=Path, required=True)
    return p


def _costs(args: argparse.Namespace, dsn: str) -> int:
    report = build_cost_report(dsn, args.tenant, args.since)
    csv_path, md_path = write_cost_report(report, args.out)
    print(f"wrote {csv_path} and {md_path}")
    return 0


def _export(args: argparse.Namespace, dsn: str) -> int:
    result = export_assessment(dsn, args.tenant, args.assessment, args.out)
    if not result.found:
        print(f"assessment {args.assessment} not found for this tenant", file=sys.stderr)
        return 5
    print(f"wrote {result.json_path} and {result.md_path}")
    if not result.chain_ok:
        print("AUDIT CHAIN BROKEN: see the export for details", file=sys.stderr)
        return 4
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        envfile.load()  # real environment variables always win
    except envfile.EnvFileError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    dsn = os.environ.get("AUTOSP_DATABASE_URL")
    if not dsn:
        print("AUTOSP_DATABASE_URL is not set", file=sys.stderr)
        return 2
    if args.command == "export":
        return _export(args, dsn)
    if args.command == "costs":
        return _costs(args, dsn)
    github = None
    if args.github_repo:
        token = os.environ.get("AUTOSP_GITHUB_TOKEN")
        if not token:
            print("--github-repo needs AUTOSP_GITHUB_TOKEN", file=sys.stderr)
            return 2
        github = GitHubClient(os.environ.get("AUTOSP_GITHUB_API", "https://api.github.com"), token)
    cfg = PipelineConfig(
        tenant_id=args.tenant,
        project_id=args.project,
        assessment_id=args.assessment,
        repo=args.repo,
        authorization_basis=args.authorization,
        artifact_dir=args.artifacts,
        prices=load_prices(),
        authorized_paths=tuple(p.strip() for p in args.paths.split(",") if p.strip()),
        enabled_cwes=tuple(c.strip() for c in args.cwes.split(",") if c.strip()),
        max_cost_usd=args.max_cost_usd,
        github_repo=args.github_repo,
        base_branch=args.base_branch,
    )
    deps = PipelineDeps(dsn=dsn, model_factory=load_factory(args.model_factory), github=github)
    try:
        if args.osv is not None:
            result = run_pipeline_osv(args.osv.read_bytes(), cfg, deps)
        else:
            result = run_pipeline(args.sarif.read_bytes(), cfg, deps)
    except ScopeError as exc:
        print(f"rejected: {exc}", file=sys.stderr)
        return 3
    print(f"findings={result.findings_total} suppressed={result.suppressed}")
    for run in result.runs:
        report = run.report_paths[0] if run.report_paths else "pending (awaiting human approval)"
        print(f"{run.finding.finding_id}: {run.job.state.value} report={report}")
    return 0
