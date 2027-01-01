"""Command line: `python -m autosp run --sarif F --repo R --tenant UUID --project P --assessment A`.

The model provider is supplied as an import path to a factory `(stage: str) -> ModelClient`
(`--model-factory package.module:function`), so no provider is hard-coded here (D-003). The
database comes from AUTOSP_DATABASE_URL. GitHub delivery is optional (--github-repo): with
AUTOSP_GITHUB_TOKEN if set, otherwise a repo-scoped token minted from the App credentials for the
installation mapped to the tenant (Task 035).
"""

from __future__ import annotations

import argparse
import dataclasses
import importlib
import json
import os
import signal
import subprocess
import sys
import threading
import uuid
from collections.abc import Callable, Sequence
from datetime import date, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from autosp import (
    backfill,
    banner,
    check_repo,
    compliance,
    discovery,
    doctor,
    envfile,
    evidence_pack,
    false_closure,
    lock_refresh,
    recommend,
    rollback,
    tenant_admin,
)
from autosp import speed as speed_metrics
from autosp.agents import providers
from autosp.agents.advisor import advise
from autosp.agents.model_client import ModelClient
from autosp.cost import load_prices
from autosp.cost_report import build_report as build_cost_report
from autosp.cost_report import write_report as write_cost_report
from autosp.dashboard.auth import AuthConfigError
from autosp.dashboard.auth import config_from_env as dashboard_auth_config
from autosp.dashboard.server import make_server as dashboard_server
from autosp.db import append_audit, tenant_session
from autosp.export import export_assessment
from autosp.false_closure import VERDICTS
from autosp.github.app_auth import installation_token
from autosp.github.client import GitHubClient, GitHubError
from autosp.github.service import (
    WEBHOOK_PATH,
    ServiceConfig,
    WebhookService,
    make_server,
    run_in_thread,
    run_until_stopped,
)
from autosp.java.runners import RUNNERS as JAVA_RUNNERS
from autosp.node.runners import RUNNERS as NODE_RUNNERS
from autosp.php.runners import RUNNERS as PHP_RUNNERS
from autosp.pipeline import (
    PipelineConfig,
    PipelineDeps,
    ScopeError,
    resume_scope,
    run_pipeline,
    run_pipeline_osv,
    run_resume,
    run_scan,
)
from autosp.testplan import (
    PHP_LANGUAGES,
    SETTING_RUNNERS,
    TestPlan,
    TestSetupError,
    follow_calls,
    load_settings,
    plan_for,
    switch,
)
from autosp.usage import UsageLog


def _codeql_flag(p: argparse.ArgumentParser) -> None:
    """Task 065 (D-053): operator-only; CodeQL never starts any other way."""
    p.add_argument(
        "--codeql",
        metavar="OWNER/NAME",
        help="also run CodeQL, for autosp's open-source outreach only: --repo must be a clean "
        "checkout of this public, OSI-licensed GitHub.com repository (checked before it runs)",
    )


def _worth_flag(p: argparse.ArgumentParser) -> None:
    """Task 120 (D-134)."""
    p.add_argument(
        "--fix-worth-checking",
        action="store_true",
        help="PHP with --scan: also send the results that are only worth checking to fixing "
        "(default: only likely bugs, whose value was followed from a request)",
    )


def _test_flags(p: argparse.ArgumentParser) -> None:
    """Task 053: one-off test settings; they win over config/tenant_policies.toml."""
    p.add_argument(
        "--test-runner", choices=sorted(SETTING_RUNNERS | NODE_RUNNERS | JAVA_RUNNERS | PHP_RUNNERS)
    )
    p.add_argument(
        "--test-arg",
        action="append",
        help="argument for the suite's test command (repeatable; --test-arg=-k for dashes)",
    )
    p.add_argument("--python", help="Python minor version for the tests, e.g. 3.12")
    p.add_argument(
        "--language", help="the repo's language: python (default), javascript, java or php"
    )
    p.add_argument("--node", help="Node major version for JavaScript tests, e.g. 24")
    p.add_argument("--java", help="JDK major version for Java tests, e.g. 21")
    p.add_argument("--php", help="PHP version for PHP tests, e.g. 8.4")
    p.add_argument(
        "--dependencies",
        action="append",
        help="off, auto, or a hashed requirements file / uv.lock in the repo (repeatable; D-048)",
    )
    p.add_argument(
        "--service",
        action="append",
        choices=["postgres", "mysql", "redis", "mongodb"],
        help="give every test run its own throwaway database (D-051, D-105); redis and mongodb "
        "for JavaScript only, always at localhost (D-123)",
    )
    p.add_argument("--postgres-url-env", help="the database URL variable (DATABASE_URL)")
    p.add_argument(
        "--test-left-out",
        action="append",
        help="what the narrowing --test-arg values leave out, e.g. browser tests (repeatable); "
        "check-repo then says READY (narrowed) (Task 105)",
    )
    p.add_argument(
        "--repo-policy",
        help="use this repo entry of tenant_policies.toml (default: --github-repo); "
        "no GitHub client (Task 058)",
    )


def _policy_name(args: argparse.Namespace) -> str | None:
    """The tenant_policies.toml repo entry: --repo-policy, else --github-repo."""
    name: str | None = args.repo_policy or args.github_repo
    return name


def _test_plan(args: argparse.Namespace) -> TestPlan:
    return plan_for(
        args.repo,
        args.tenant,
        _policy_name(args),
        runner=args.test_runner,
        python=args.python,
        args=tuple(args.test_arg) if args.test_arg else None,
        dependencies=tuple(args.dependencies) if args.dependencies else None,
        services=tuple(args.service) if args.service else None,
        postgres_url_env=args.postgres_url_env,
        language=args.language,
        node=args.node,
        java=args.java,
        php=args.php,
        left_out=tuple(args.test_left_out) if getattr(args, "test_left_out", None) else None,
    )


def _node_binary(spec: str) -> int:
    """Task 106 (D-112): find spec's official prebuilt binary, download it without running it and
    print the entry for config/node_binaries.toml. A person reviews and commits it."""
    from autosp.deps import DepsError
    from autosp.node import binaries

    try:
        print(binaries.find(spec))
    except DepsError as exc:
        print(f"node-binary: {exc}" + (f"\n  fix: {exc.fix}" if exc.fix else ""), file=sys.stderr)
        return 1
    print("# review: the URL is the project's own release, then add to config/node_binaries.toml")
    return 0


def _refresh_lock(args: argparse.Namespace) -> int:
    """Task 107 (D-113): the repo's lock with old hashes upgraded, no version changed. Exit 0, 2
    not configured, or 3 refused. Without --open-pr: no database, no GitHub."""
    from autosp.node.refresh import refresh

    client, dsn = None, os.environ.get("AUTOSP_DATABASE_URL", "")
    if args.open_pr:
        if args.tenant is None or not args.github_repo:
            print("rejected: --open-pr needs --tenant and --github-repo", file=sys.stderr)
            return check_repo.REFUSED
        if not dsn:
            print("AUTOSP_DATABASE_URL is not set", file=sys.stderr)
            return 2
    try:
        if not args.authorization.strip():
            raise TestSetupError("no authorization basis given")
        if not args.repo.is_dir():
            raise TestSetupError(f"repository {args.repo} is not available")
        if args.open_pr:
            client = _run_client(dsn, args.tenant, args.github_repo)
            if client is None:
                return 2
            if stale := checkout_mismatch(args.repo, client, args.github_repo, args.base_branch):
                raise TestSetupError(stale)
        result = refresh(args.repo)
        if result is None:
            print("nothing to refresh: every entry already has a sha512")
            return 0
        head = lock_refresh.committed_head(args.repo, result) if client else ""
    except (TestSetupError, lock_refresh.LockRefreshRefused) as exc:
        print(f"rejected: {exc}", file=sys.stderr)
        if fix := getattr(exc, "fix", ""):
            print(f"fix: {fix}", file=sys.stderr)
        if client is not None:
            lock_refresh.audit_refused(
                dsn, args.tenant, args.github_repo, args.authorization, str(exc)
            )
        return check_repo.REFUSED
    print(f"{result.lock}: {result.entries} old entries refreshed, no version changed")
    for p in result.packages:
        old = f"matches the lock's {', '.join(p.matched)}" if p.matched else "NO EARLIER HASH"
        print(f"  {p.spec}: {old}")
    if args.out:
        args.out.write_bytes(result.new)
        print(f"wrote {args.out}")
    if client is None:
        print("the repo was not changed; --open-pr offers this as a pull request")
        return 0
    try:
        offered = lock_refresh.offer(
            dsn, args.tenant, client, args.github_repo, args.base_branch, result, head,
            args.authorization,
        )  # fmt: skip
    except GitHubError as exc:
        lock_refresh.audit_refused(dsn, args.tenant, args.github_repo, args.authorization, str(exc))
        print(f"GitHub refused: {exc}", file=sys.stderr)
        print(f"check {args.github_repo} for a left-over {lock_refresh.BRANCH_PREFIX} branch",
              file=sys.stderr)  # fmt: skip
        return check_repo.REFUSED
    print(f"pull request {offered.status}: {offered.pr_url}")
    print("autosp never merges: review and merge (or close) it yourself.")
    return 0


def _java_lock(args: argparse.Namespace) -> int:
    """Task 303 (D-302): write autosp-java.lock and print it; exit 0, or 3 refused."""
    from autosp.java.lockgen import make_lock

    try:
        if not args.repo.is_dir():
            raise TestSetupError(f"repository {args.repo} is not available")
        text = make_lock(args.repo)
    except TestSetupError as exc:
        print(f"rejected: {exc}", file=sys.stderr)
        if exc.fix:
            print(f"fix: {exc.fix}", file=sys.stderr)
        return check_repo.REFUSED
    out = args.out or args.repo / "autosp-java.lock"
    out.write_text(text, "utf-8", newline="\n")
    print(text, end="")
    print(f"wrote {out}: review it, then keep it with the repo", file=sys.stderr)
    return 0


def _check_repo(args: argparse.Namespace) -> int:
    """Task 055: the readiness report; exit 0 ready, 1 not ready, 3 refused."""
    try:
        if not args.authorization.strip():
            raise TestSetupError("no authorization basis recorded for this check")
        if not args.repo.is_dir():
            raise TestSetupError(f"repository {args.repo} is not available")
        plan = _test_plan(args)
        flags = {
            "test_runner": args.test_runner,
            "python": args.python,
            "language": args.language,
            "node": args.node,
            "java": args.java,
            "php": args.php,
        }
        origin = check_repo.sources(
            args.repo, load_settings(args.tenant, _policy_name(args)), flags
        )
        report = check_repo.check(args.repo, plan, args.authorization, origin=origin)
    except TestSetupError as exc:
        print(f"rejected: {exc}", file=sys.stderr)
        return check_repo.REFUSED
    print(json.dumps(report.as_dict(), indent=2) if args.json else report.render())
    return report.exit_code


def load_factory(spec: str) -> Callable[[str], ModelClient]:
    if spec == "env":
        return providers.from_env()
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
        "--scan",
        action="store_true",
        help="autosp runs Semgrep and osv-scanner itself on --repo (D0.1; narrow coverage)",
    )
    src.add_argument(
        "--osv", type=Path, help="osv-scanner JSON (dependency findings; add SCA to --cwes)"
    )
    r.add_argument("--repo", type=Path, required=True)
    r.add_argument("--tenant", type=uuid.UUID, required=True)
    r.add_argument("--project", required=True)
    r.add_argument("--assessment", required=True)
    r.add_argument("--authorization", required=True, help="scope/authorization record id")
    r.add_argument("--paths", default="*", help="comma-separated authorized path globs")
    r.add_argument(
        "--cwes",
        help="comma-separated classes to remediate (default CWE-89; with --scan CWE-89,CWE-79,SCA)",
    )
    r.add_argument(
        "--model-factory",
        default="env",
        help="'env' (MODEL_PROVIDER etc.) or package.module:function",
    )
    r.add_argument("--artifacts", type=Path, default=Path("artifacts"))
    r.add_argument(
        "--advise",
        action="store_true",
        help="recommendations (advice, not verified fixes) for findings not fixed with proof",
    )
    r.add_argument("--max-cost-usd", type=float, default=25.0)
    r.add_argument("--github-repo")
    r.add_argument("--base-branch", default="main")
    _codeql_flag(r)
    _worth_flag(r)
    _test_flags(r)
    e = sub.add_parser("export", help="export one assessment with its audit trail")
    e.add_argument("--tenant", type=uuid.UUID, required=True)
    e.add_argument("--assessment", required=True)
    e.add_argument("--out", type=Path, required=True)
    ev = sub.add_parser("evidence-pack", help="one evidence summary across a tenant's assessments")
    ev.add_argument("--tenant", type=uuid.UUID, required=True)
    ev.add_argument("--since", type=date.fromisoformat, help="YYYY-MM-DD (default: all)")
    ev.add_argument("--until", type=date.fromisoformat, help="YYYY-MM-DD (default: now)")
    ev.add_argument("--out", type=Path, default=Path("artifacts") / "evidence")
    ev.add_argument(
        "--assessment", action="append", default=[], help="limit to this assessment (repeatable)"
    )
    ce = sub.add_parser(
        "compliance-export",
        help="SOC 2 / ISO 27001 supporting-evidence bundle for verified, merged fixes (B1)",
    )
    ce.add_argument("--tenant", type=uuid.UUID, required=True)
    ce.add_argument("--since", type=date.fromisoformat, help="YYYY-MM-DD (default: all)")
    ce.add_argument("--until", type=date.fromisoformat, help="YYYY-MM-DD (default: now)")
    ce.add_argument("--out", type=Path, default=Path("artifacts") / "compliance")
    sv = sub.add_parser("serve", help="run the GitHub webhook service")
    sv.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    sv.add_argument("--port", type=int, default=8080)
    sv.add_argument("--artifacts", type=Path, default=Path("artifacts"))
    db = sub.add_parser("dashboard", help="read-only web dashboard for one tenant (Task 051)")
    db.add_argument("--tenant", type=uuid.UUID, required=True)
    db.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    db.add_argument("--port", type=int, default=8787)
    sub.add_parser("doctor", help="check configuration, database, GitHub App and model")
    ck = sub.add_parser(
        "check-repo", help="does the repo's own suite run in the sandbox? no model calls (055)"
    )
    ck.add_argument("--repo", type=Path, required=True, help="local checkout of the repository")
    ck.add_argument("--authorization", required=True, help="scope/authorization record id")
    ck.add_argument("--tenant", type=uuid.UUID, help="use this tenant's test settings")
    ck.add_argument("--github-repo", help="owner/name, for the tenant's per-repo settings")
    ck.add_argument("--json", action="store_true", help="print the report as JSON")
    _test_flags(ck)
    jl = sub.add_parser(
        "java-lock", help="operator: make autosp-java.lock from pom.xml, for review (303)"
    )
    jl.add_argument("--repo", type=Path, required=True, help="local checkout with pom.xml")
    jl.add_argument("--out", type=Path, help="where to write (default: <repo>/autosp-java.lock)")
    rl = sub.add_parser(
        "refresh-lock",
        help="operator: upgrade old hashes in package-lock.json or yarn.lock, no version changes; "
        "--open-pr offers it as a pull request (107)",
    )
    rl.add_argument("--repo", type=Path, required=True, help="local checkout of the repository")
    rl.add_argument("--authorization", required=True, help="scope/authorization record id")
    rl.add_argument("--out", type=Path, help="also save the refreshed lock here")
    rl.add_argument("--open-pr", action="store_true", help="open a pull request (never merged)")
    rl.add_argument("--tenant", type=uuid.UUID, help="needed with --open-pr")
    rl.add_argument("--github-repo", help="owner/name, needed with --open-pr")
    rl.add_argument("--base-branch", default="main")
    nb = sub.add_parser(
        "node-binary", help="operator: print the binary-list entry for a native npm package (106)"
    )
    nb.add_argument("spec", help="exact name@version, e.g. sqlite3@6.0.1")
    sc = sub.add_parser("scan", help="scan-only: list what autosp's own scanners find (D0.1)")
    sc.add_argument("--repo", type=Path, required=True)
    sc.add_argument("--tenant", type=uuid.UUID, required=True)
    sc.add_argument("--authorization", required=True, help="scope/authorization record id")
    sc.add_argument("--out", type=Path, help="also write the record and findings as JSON")
    sc.add_argument(
        "--advise",
        action="store_true",
        help="recommendations for what was found (advice, not verified fixes; calls the model)",
    )
    sc.add_argument("--model-factory", default="env", help="used only with --advise")
    sc.add_argument(
        "--language",
        choices=["python", "javascript", "php"],
        help="which rules to scan with (default: the tenant policy's language, else python)",
    )
    sc.add_argument("--repo-policy", help="use this repo entry of tenant_policies.toml")
    _codeql_flag(sc)
    t = sub.add_parser("tenant", help="operator: add tenants, map GitHub App installations")
    tsub = t.add_subparsers(dest="tenant_command", required=True)
    ta = tsub.add_parser("add", help="create a tenant (refuses a duplicate id or name)")
    ta.add_argument("--name", required=True)
    ta.add_argument("--id", type=uuid.UUID, help="tenant id (default: a new random id)")
    tm = tsub.add_parser("map-installation", help="route a GitHub App installation to a tenant")
    tm.add_argument("--tenant", type=uuid.UUID, required=True)
    tm.add_argument("--installation", type=int, required=True)
    tsub.add_parser("list", help="tenants with their mapped installations")
    a = sub.add_parser("audit", help="false-closure audit: pending, record, summary")
    asub = a.add_subparsers(dest="audit_command", required=True)
    ap = asub.add_parser("pending", help="sampled verified fixes without a verdict")
    ap.add_argument("--tenant", type=uuid.UUID, required=True)
    ar = asub.add_parser("record", help="record a human auditor's verdict")
    ar.add_argument("--tenant", type=uuid.UUID, required=True)
    ar.add_argument("--job", required=True)
    ar.add_argument("--verdict", choices=VERDICTS, required=True)
    ar.add_argument("--auditor", required=True)
    ar.add_argument("--notes", default="")
    ar.add_argument("--evidence")
    ar.add_argument("--corrects", type=int, help="id of the verdict this one corrects")
    asm = asub.add_parser("summary", help="false-closure rate with its sample size")
    asm.add_argument("--tenant", type=uuid.UUID, required=True)
    sp = sub.add_parser("speed", help="time to close, measured from the audit log (A1)")
    sp.add_argument("--tenant", type=uuid.UUID, required=True)
    sp.add_argument("--since", type=date.fromisoformat, help="YYYY-MM-DD (default: all)")
    sp.add_argument("--until", type=date.fromisoformat, help="YYYY-MM-DD (default: now)")
    rb = sub.add_parser("rollback", help="open a revert PR for a merged autosp fix (A4)")
    rb.add_argument("--tenant", type=uuid.UUID, required=True)
    rb.add_argument("--job", required=True)
    rb.add_argument("--reason", required=True, help="why it is being undone (audited)")
    rs = sub.add_parser("resume", help="re-run the findings a provider failure stopped (048)")
    rs.add_argument("--tenant", type=uuid.UUID, required=True)
    rs.add_argument("--assessment", required=True)
    rs.add_argument("--repo", type=Path, required=True)
    rs.add_argument("--project", default="resumed")
    rs.add_argument("--model-factory", default="env")
    rs.add_argument("--artifacts", type=Path, default=Path("artifacts"))
    rs.add_argument("--max-cost-usd", type=float, default=25.0)
    rs.add_argument("--github-repo")
    rs.add_argument("--base-branch", default="main")
    _test_flags(rs)
    bf = sub.add_parser("backfill-records", help="fill per-job records from report files (049)")
    bf.add_argument("--tenant", type=uuid.UUID, required=True)
    bf.add_argument("--artifacts", type=Path, default=Path("artifacts"))
    bf.add_argument("--dry-run", action="store_true", help="show the counts; write nothing")
    bf.add_argument(
        "--repair-rejected",
        action="store_true",
        help="only fix REJECTED jobs whose record still says remediation-ready (050)",
    )
    c = sub.add_parser("costs", help="cost report across runs")
    c.add_argument("--tenant", type=uuid.UUID, required=True)
    c.add_argument("--since", type=datetime.fromisoformat)
    c.add_argument("--out", type=Path, required=True)
    return p


def _git(repo: Path, *args: str) -> str | None:
    try:
        out = subprocess.run(
            ["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=30, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out.stdout.strip() if out.returncode == 0 else None


def checkout_mismatch(
    repo: Path, client: GitHubClient, github_repo: str, base_branch: str, git: Any = _git
) -> str | None:
    """Onboarding dry run, 2026-10-29: patching a stale or modified checkout would open a PR whose
    fix was made against code that isn't on the remote branch. None means the checkout matches."""
    head = git(repo, "rev-parse", "HEAD")
    if not head:
        return f"--repo {repo} is not a git checkout; clone {github_repo} and pull {base_branch}"
    remote = client.request("GET", f"/repos/{github_repo}/git/ref/heads/{base_branch}")
    remote_sha = str((remote or {}).get("object", {}).get("sha", ""))
    if head != remote_sha:
        return (
            f"checkout is not at {github_repo}'s {base_branch} head ({head[:7]} locally, "
            f"{remote_sha[:7]} on GitHub). Run `git -C {repo} checkout {base_branch}` and "
            f"`git -C {repo} pull`, then retry"
        )
    if git(repo, "status", "--porcelain"):
        return f"checkout {repo} has uncommitted changes; commit, stash or discard them first"
    return None


def _run_client(dsn: str, tenant: uuid.UUID, repo: str) -> GitHubClient | None:
    """AUTOSP_GITHUB_TOKEN if set; else mint a token for the tenant's mapped installation."""
    base = os.environ.get("AUTOSP_GITHUB_API", "https://api.github.com")
    token = os.environ.get("AUTOSP_GITHUB_TOKEN")
    if token:
        return GitHubClient(base, token)
    clients = _app_clients()
    if clients is None:
        print(
            "--github-repo needs AUTOSP_GITHUB_TOKEN, or AUTOSP_GITHUB_APP_ID and "
            "AUTOSP_GITHUB_PRIVATE_KEY_PATH with an installation mapped to the tenant",
            file=sys.stderr,
        )
        return None
    with tenant_session(dsn, tenant) as conn:
        rows = conn.execute(
            "SELECT installation_id FROM github_installations WHERE tenant_id = %s",
            (str(tenant),),
        ).fetchall()
    if len(rows) != 1:
        print(
            f"--github-repo: tenant has {len(rows)} mapped installations (need exactly 1); "
            "see `autosp tenant map-installation`",
            file=sys.stderr,
        )
        return None
    return clients(int(rows[0][0]), repo)


def _app_clients() -> Callable[[int, str], GitHubClient] | None:
    """Repo-scoped installation-token clients for the retention loop, or None without App creds."""
    app_id = os.environ.get("AUTOSP_GITHUB_APP_ID", "")
    key_path = os.environ.get("AUTOSP_GITHUB_PRIVATE_KEY_PATH", "")
    if not app_id or not key_path or not Path(key_path).is_file():
        return None
    base = os.environ.get("AUTOSP_GITHUB_API", "https://api.github.com")

    def client(installation: int, repo: str) -> GitHubClient:
        pem = Path(key_path).read_text("utf-8")
        token = installation_token(base, app_id, pem, installation, repo.split("/", 1)[-1])
        return GitHubClient(base, token)

    return client


def _serve(args: argparse.Namespace, dsn: str, stop: threading.Event | None = None) -> int:
    secret = os.environ.get("AUTOSP_GITHUB_WEBHOOK_SECRET", "")
    bot = os.environ.get("AUTOSP_GITHUB_BOT_LOGIN", "")
    if not secret or not bot:
        print(
            "serve needs AUTOSP_GITHUB_WEBHOOK_SECRET and AUTOSP_GITHUB_BOT_LOGIN", file=sys.stderr
        )
        return 2
    service = WebhookService(
        ServiceConfig(dsn, secret, bot, load_prices(), args.artifacts, github=_app_clients()),
        background=run_in_thread,  # retention runs after the webhook reply (Task 032)
    )
    server = make_server(service, args.host, args.port)
    host, port = str(server.server_address[0]), int(server.server_address[1])
    print(f"listening on http://{host}:{port}{WEBHOOK_PATH} (Ctrl+C to stop)", flush=True)
    stop = stop or threading.Event()
    on_main = threading.current_thread() is threading.main_thread()
    previous = signal.signal(signal.SIGINT, lambda *_: stop.set()) if on_main else None
    try:
        run_until_stopped(server, stop)
    finally:
        if on_main:
            signal.signal(signal.SIGINT, previous)
    print("stopped", flush=True)
    return 0


def _dashboard(args: argparse.Namespace, dsn: str, stop: threading.Event | None = None) -> int:
    local = ("127.0.0.1", "::1", "localhost")
    try:
        shown = "127.0.0.1" if args.host == "0.0.0.0" else args.host
        login = dashboard_auth_config(os.environ, f"http://{shown}:{args.port}")
    except AuthConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    server = dashboard_server(dsn, args.tenant, args.host, args.port, auth_config=login)
    host, port = str(server.server_address[0]), int(server.server_address[1])
    if login is None and host not in local:
        print(
            "warning: the dashboard has no login; anyone who can reach it can read it",
            file=sys.stderr,
        )
    if login is not None:
        print(f"GitHub sign-in on; callback URL: {login.callback_url}", flush=True)
        if not login.secure and urlsplit(login.public_url).hostname not in local:
            print(
                "warning: sign-in over plain http can be intercepted; put TLS in front of it",
                file=sys.stderr,
            )
    print(f"dashboard on http://{host}:{port}/ (read-only, Ctrl+C to stop)", flush=True)
    stop = stop or threading.Event()
    on_main = threading.current_thread() is threading.main_thread()
    previous = signal.signal(signal.SIGINT, lambda *_: stop.set()) if on_main else None
    try:
        run_until_stopped(server, stop)
    finally:
        if on_main:
            signal.signal(signal.SIGINT, previous)
    print("stopped", flush=True)
    return 0


def _speed(args: argparse.Namespace, dsn: str) -> int:
    report = speed_metrics.tenant_report(dsn, args.tenant, args.since, args.until)
    print("\n".join(report.lines()))
    return 0


def _rollback(args: argparse.Namespace, dsn: str) -> int:
    repo = rollback.fix_repo(dsn, args.tenant, args.job)
    if repo is None:
        print(f"no autosp fix PR recorded for job {args.job}", file=sys.stderr)
        return 1
    client = _run_client(dsn, args.tenant, repo)
    if client is None:
        return 2
    result = rollback.request_rollback(dsn, args.tenant, client, args.job, args.reason)
    print(f"rollback {result.status}: {result.reason}")
    for path in result.files:
        print(f"  {path}")
    if result.pr_url:
        print(result.pr_url)
        print("autosp never merges: review and merge (or close) the revert PR yourself.")
    return 0 if result.status in ("opened", "existing") else 1


def _backfill(args: argparse.Namespace, dsn: str) -> int:
    if args.repair_rejected:
        jobs = backfill.repair_rejected(dsn, args.tenant, dry_run=args.dry_run)
        print(f"REJECTED jobs still saying remediation-ready: {len(jobs)}")
        print("\n".join(f"  {j}" for j in jobs) or "  none")
        print("dry run: nothing written" if args.dry_run else f"repaired {len(jobs)} record(s)")
        return 0
    plans = backfill.run(dsn, args.tenant, args.artifacts, dry_run=args.dry_run)
    print("\n".join(backfill.summary(plans)))
    print("dry run: nothing written" if args.dry_run else f"wrote {len(plans)} record(s)")
    return 0


def _resume(args: argparse.Namespace, dsn: str) -> int:
    github = None
    if args.github_repo:
        github = _run_client(dsn, args.tenant, args.github_repo)
        if github is None:
            return 2
        stale = checkout_mismatch(args.repo, github, args.github_repo, args.base_branch)
        if stale:
            print(f"rejected: {stale}", file=sys.stderr)
            return 3
    try:
        basis, paths = resume_scope(dsn, args.tenant, args.assessment)
        cfg = PipelineConfig(
            tenant_id=args.tenant,
            project_id=args.project,
            assessment_id=args.assessment,
            repo=args.repo,
            authorization_basis=basis,
            artifact_dir=args.artifacts,
            prices=load_prices(),
            authorized_paths=paths,
            max_cost_usd=args.max_cost_usd,
            github_repo=args.github_repo,
            base_branch=args.base_branch,
            test_plan=_test_plan(args),
        )
        deps = PipelineDeps(dsn, load_factory(args.model_factory), github=github)
        result = run_resume(cfg, deps)
    except (ScopeError, TestSetupError, providers.DevRepoRefused) as exc:
        print(f"rejected: {exc}", file=sys.stderr)
        return 3
    except providers.ProviderConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    for run in result.runs:
        print(f"{run.finding.finding_id}: {run.job.state.value}")
    return 0


def _costs(args: argparse.Namespace, dsn: str) -> int:
    report = build_cost_report(dsn, args.tenant, args.since)
    csv_path, md_path = write_cost_report(report, args.out)
    print(f"wrote {csv_path} and {md_path}")
    return 0


def _tenant(args: argparse.Namespace, dsn: str) -> int:
    try:
        if args.tenant_command == "add":
            tenant_id = tenant_admin.add_tenant(dsn, args.name, args.id)
            print(f"tenant {tenant_id} created ({args.name.strip()})")
        elif args.tenant_command == "map-installation":
            tenant_admin.map_installation(dsn, args.tenant, args.installation)
            print(f"installation {args.installation} mapped to tenant {args.tenant}")
        else:
            for row in tenant_admin.list_tenants(dsn):
                installs = ", ".join(str(i) for i in row["installations"]) or "none"
                print(f"{row['id']}  {row['name']}  installations: {installs}")
    except tenant_admin.SetupRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 6
    return 0


def _audit(args: argparse.Namespace, dsn: str) -> int:
    policy = false_closure.load_policy()
    with tenant_session(dsn, args.tenant) as conn:
        if args.audit_command == "pending":
            jobs = false_closure.pending(conn)
            print("\n".join(jobs) if jobs else "no sampled fixes awaiting a verdict")
            return 0
        if args.audit_command == "summary":
            print("\n".join(false_closure.summary(conn, policy).lines()))
            return 0
        try:
            row_id = false_closure.record_verdict(
                conn,
                args.tenant,
                args.job,
                args.verdict,
                args.auditor,
                args.notes,
                args.evidence,
                args.corrects,
            )
        except false_closure.AuditRefused as exc:
            print(f"refused: {exc}", file=sys.stderr)
            return 3
    print(f"recorded verdict {row_id} ({args.verdict}) for {args.job}")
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


def _cwes(args: argparse.Namespace) -> tuple[str, ...]:
    if args.cwes is None:
        return discovery.DEFAULT_SCAN_CWES if getattr(args, "scan", False) else ("CWE-89",)
    return tuple(c.strip() for c in args.cwes.split(",") if c.strip())


def _scan(args: argparse.Namespace, dsn: str) -> int:
    """Scan-only (Task 038): list what autosp's scanners find; nothing is remediated or stored
    except the audited discovery record."""
    if not args.authorization.strip():
        print("rejected: no authorization basis given", file=sys.stderr)
        return 3
    try:
        settings = load_settings(args.tenant, args.repo_policy)
        language = args.language or settings.get("language")
        follow = follow_calls(settings, language)
        pages = switch(settings, language, "browser_pages")
    except TestSetupError as exc:
        print(f"rejected: {exc}", file=sys.stderr)
        return 3
    if args.codeql and language in ("javascript", *PHP_LANGUAGES):
        print(f"rejected: {discovery.CODEQL_PYTHON_ONLY}", file=sys.stderr)
        return 3
    found = discovery.discover(
        args.repo,
        "scan-only",
        codeql_repo=args.codeql,
        language=language or "python",
        follow_calls=follow,
        browser_pages=pages,
    )
    entry = {"scope": "scan-only", "repo": args.repo.name, "authorization": args.authorization}
    with tenant_session(dsn, args.tenant) as conn:
        append_audit(conn, args.tenant, "discovery.completed", {**entry, **found.record()})
    print("\n".join(found.lines()))
    for f in [*found.code_findings, *found.dependency_findings]:
        title = f.title if follow and " Path: " in f.title else f.title[:120]  # Task 116: in full
        print(f"- {f.finding_id} {f.category} {f.location}: {title}")
    recs = _scan_advice(args, dsn, found) if args.advise else []
    for rec in recs:
        print("\n".join(rec.lines()))
    if args.out:
        rows = [
            {
                "finding_id": f.finding_id,
                "category": f.category,
                "location": f.location,
                "title": f.title,
            }
            for f in [*found.code_findings, *found.dependency_findings]
        ]
        doc = {**found.record(), "findings": rows, "recommendations": [x.as_dict() for x in recs]}
        args.out.write_text(json.dumps(doc, indent=2), "utf-8")
    return 7 if found.any_error else 0


def _scan_advice(
    args: argparse.Namespace, dsn: str, found: discovery.Discovery
) -> list[recommend.Recommendation]:
    """Task 040: advice for scan-only findings. Nothing was reproduced or attempted, so the code
    caps confidence at medium (or low without a precise location)."""
    factory = load_factory(args.model_factory)
    check = getattr(factory, "check_repo", None)
    if callable(check):
        check(args.repo)  # free-tier providers: testapps/ and allowlisted repos only
    out = []
    for f in [*found.code_findings, *found.dependency_findings]:
        ev = recommend.Evidence(source=f.source_tool, severity=f.severity, location=f.location)
        job = f"advise-scan-only-{f.finding_id}"
        context = " ".join(
            x
            for x in (
                "Found by autosp's own scanner. Not reproduced; no fix attempted.",
                recommend.missing_file_note(args.repo, f.location),
            )
            if x
        )
        run = advise(f, args.repo, context, client=factory("advisor"), usage=UsageLog(), job_id=job)
        readable, read = recommend.readability(
            args.repo, f.location, run.read_ok, run.read_rejected
        )
        ev = dataclasses.replace(ev, code_readable=readable, target_read=read)
        base = {"scope": "scan-only", "repo": args.repo.name, "finding_id": f.finding_id}
        try:
            rec = recommend.build(f, ev, run.advice)
        except recommend.RecommendationRefused as exc:
            with tenant_session(dsn, args.tenant) as conn:
                append_audit(
                    conn, args.tenant, "recommendation.refused", {**base, "reason": str(exc)}
                )
            continue
        with tenant_session(dsn, args.tenant) as conn:
            entry = {**base, "content_sha256": rec.digest(), "recommendation": rec.as_dict()}
            append_audit(conn, args.tenant, "recommendation.created", entry)
        out.append(rec)
    return out


def _compliance_export(args: argparse.Namespace, dsn: str) -> int:
    try:
        result = compliance.export(dsn, args.tenant, args.out, args.since, args.until)
    except compliance.MappingError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    print(f"wrote {result.directory} and {result.zip_path} (manifest {result.manifest_sha256})")
    print("supporting evidence only; not a certification or audit opinion")
    if not result.chain_ok:
        print("AUDIT CHAIN BROKEN: see the bundle README for details", file=sys.stderr)
        return 4
    return 0


def _evidence_pack(args: argparse.Namespace, dsn: str) -> int:
    try:
        result = evidence_pack.generate(
            dsn, args.tenant, args.out, args.since, args.until, tuple(args.assessment)
        )
    except ValueError as exc:
        print(f"rejected: {exc}", file=sys.stderr)
        return 3
    print(
        f"wrote {result.md_path}, {result.json_path} and {result.html_path} "
        f"(sha256 {result.content_sha256})"
    )
    if not result.chain_ok:
        print("AUDIT CHAIN BROKEN: see the evidence pack for details", file=sys.stderr)
        return 4
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        envfile.load()  # real environment variables always win
    except envfile.EnvFileError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    if args.command in ("run", "scan", "doctor"):
        repo = getattr(args, "repo", None)
        banner.show(
            args.command,
            str(repo) if repo else None,
            getattr(args, "assessment", None),
            getattr(args, "cwes", None),
        )
    if args.command == "doctor":
        return doctor.report(doctor.run_checks())
    if args.command == "check-repo":  # no database, no GitHub, no model client
        return _check_repo(args)
    if args.command == "java-lock":  # no database, no GitHub, no model client
        return _java_lock(args)
    if args.command == "refresh-lock":  # database and GitHub only with --open-pr
        return _refresh_lock(args)
    if args.command == "node-binary":  # no database, no GitHub, no model client
        return _node_binary(args.spec)
    dsn = os.environ.get("AUTOSP_DATABASE_URL")
    if not dsn:
        print("AUTOSP_DATABASE_URL is not set", file=sys.stderr)
        return 2
    if args.command == "export":
        return _export(args, dsn)
    if args.command == "evidence-pack":
        return _evidence_pack(args, dsn)
    if args.command == "compliance-export":
        return _compliance_export(args, dsn)
    if args.command == "speed":
        return _speed(args, dsn)
    if args.command == "rollback":
        return _rollback(args, dsn)
    if args.command == "resume":
        return _resume(args, dsn)
    if args.command == "backfill-records":
        return _backfill(args, dsn)
    if args.command == "costs":
        return _costs(args, dsn)
    if args.command == "scan":
        return _scan(args, dsn)
    if args.command == "tenant":
        return _tenant(args, dsn)
    if args.command == "audit":
        return _audit(args, dsn)
    if args.command == "serve":
        return _serve(args, dsn)
    if args.command == "dashboard":
        return _dashboard(args, dsn)
    if args.codeql and not args.scan:
        print(
            "rejected: --codeql runs CodeQL during discovery; use it with --scan", file=sys.stderr
        )
        return 3
    github = None
    if args.github_repo:
        github = _run_client(dsn, args.tenant, args.github_repo)
        if github is None:
            return 2
        stale = checkout_mismatch(args.repo, github, args.github_repo, args.base_branch)
        if stale:
            print(f"rejected: {stale}", file=sys.stderr)
            return 3
    try:
        cfg = PipelineConfig(
            tenant_id=args.tenant,
            project_id=args.project,
            assessment_id=args.assessment,
            repo=args.repo,
            authorization_basis=args.authorization,
            artifact_dir=args.artifacts,
            prices=load_prices(),
            authorized_paths=tuple(p.strip() for p in args.paths.split(",") if p.strip()),
            enabled_cwes=_cwes(args),
            max_cost_usd=args.max_cost_usd,
            advise=args.advise,
            github_repo=args.github_repo,
            base_branch=args.base_branch,
            test_plan=_test_plan(args),
        )
    except (ScopeError, TestSetupError) as exc:  # e.g. an assessment id unfit for branch names
        print(f"rejected: {exc}", file=sys.stderr)
        return 3
    if args.codeql and cfg.tests.language in ("javascript", *PHP_LANGUAGES):
        print(f"rejected: {discovery.CODEQL_PYTHON_ONLY}", file=sys.stderr)
        return 3
    try:
        factory = load_factory(args.model_factory)
    except providers.ProviderConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    deps = PipelineDeps(dsn=dsn, model_factory=factory, github=github)
    found = None
    try:
        if args.scan:
            found = discovery.discover(
                args.repo,
                args.assessment,
                codeql_repo=args.codeql,
                language=cfg.tests.language,
                follow_calls=cfg.tests.follow_calls,
                browser_pages=cfg.tests.browser_pages,
            )
            print("\n".join(found.lines()))
            if args.fix_worth_checking and found.rest is not None:  # Task 120 (D-134)
                print(
                    "the results only worth checking are sent to fixing too (--fix-worth-checking)"
                )
                found = discovery.with_worth_checking(found)
            results = run_scan(cfg, deps, found)
        elif args.osv is not None:
            results = [run_pipeline_osv(args.osv.read_bytes(), cfg, deps)]
        else:
            results = [run_pipeline(args.sarif.read_bytes(), cfg, deps)]
    except (ScopeError, TestSetupError, providers.DevRepoRefused) as exc:
        print(f"rejected: {exc}", file=sys.stderr)
        return 3
    for result in results:
        print(f"findings={result.findings_total} suppressed={result.suppressed}")
        for run in result.runs:
            pending = "pending (awaiting human approval)"
            report = run.report_paths[0] if run.report_paths else pending
            print(f"{run.finding.finding_id}: {run.job.state.value} report={report}")
    if found is not None and found.any_error:
        print("scanner error: see the discovery record above", file=sys.stderr)
        return 7
    return 0
