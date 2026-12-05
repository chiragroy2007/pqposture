"""Command-line interface: probe, guard, list-groups.

Exit codes (documented for CI):
  0  success / no regressions
  1  posture regression detected (guard); this includes live targets that
      are unreachable or INCONCLUSIVE, which are treated as regressions
      (fail-safe: unknown posture fails the guard)
  2  one or more targets unreachable (probe)
  3  usage, target-spec, or baseline-file error
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .classifier import TABLE_VERSION, iter_groups
from .probe import OFFER_MATRIX
from .report import (
    BaselineError,
    build_report,
    diff_baseline,
    load_baseline,
    render_table,
    write_baseline,
    write_json,
)
from .verdict import assess_target

DEFAULT_PORT = 443


class TargetError(ValueError):
    """A target specification or target-list file is invalid."""


def parse_target(spec: str) -> tuple[str, int]:
    """Parse 'host', 'host:port', or '[v6]:port' into (host, port)."""
    raw = spec.strip()
    if not raw:
        raise TargetError("empty target specification")
    if raw.startswith("["):  # [IPv6]:port
        host, _, rest = raw[1:].partition("]")
        if not rest:
            raise TargetError(f"malformed IPv6 target {spec!r} (missing ']')")
        if rest.startswith(":"):
            port_s = rest[1:]
        else:
            port_s = ""
    elif raw.count(":") == 1:
        host, _, port_s = raw.partition(":")
    else:
        host, port_s = raw, ""
    if not host:
        raise TargetError(f"target {spec!r} has no host")
    if port_s:
        try:
            port = int(port_s)
        except ValueError:
            raise TargetError(f"target {spec!r} has a non-integer port {port_s!r}") from None
    else:
        port = DEFAULT_PORT
    if not 1 <= port <= 65535:
        raise TargetError(f"target {spec!r} has invalid port {port} (need 1-65535)")
    return host, port


def load_targets(path: str) -> list[str]:
    """Load target specs from a JSON list or a minimal YAML subset.

    The YAML subset exists so operators can keep a simple target list without
    adding a dependency: one '- host[:port]' item per line, '#' comments and
    blank lines allowed. Anything richer should use the JSON list form.
    """
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise TargetError(f"cannot read targets file {path}: {exc}") from exc
    if text.lstrip().startswith("["):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise TargetError(f"{path}: invalid JSON: {exc}") from exc
        if not isinstance(data, list) or not all(isinstance(x, str) for x in data):
            raise TargetError(
                f"{path}: JSON target file must be a list of 'host[:port]' strings"
            )
        return data
    specs: list[str] = []
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if not line.startswith("- "):
            raise TargetError(
                f"{path}:{lineno}: expected a list item like '- host:port' "
                f"(only a minimal YAML subset is supported; use a JSON list "
                f"file for anything richer)"
            )
        specs.append(line[2:].strip())
    if not specs:
        raise TargetError(f"{path}: no targets found")
    return specs


def _collect_targets(args) -> list[str]:
    specs = list(getattr(args, "targets", []) or [])
    targets_file = getattr(args, "targets_file", None)
    if targets_file:
        specs.extend(load_targets(targets_file))
    if not specs:
        raise TargetError(
            "no targets given; pass host[:port] arguments and/or --targets FILE"
        )
    return specs


def _assess(spec: str, args):
    host, port = parse_target(spec)
    print(f"probing {host}:{port} ...", file=sys.stderr)
    return assess_target(
        host, port,
        timeout=args.timeout,
        repeats=args.repeats,
        verify_chain=not args.no_chain_verify,
    )


def cmd_probe(args) -> int:
    postures = [_assess(spec, args) for spec in _collect_targets(args)]
    report = build_report(postures)
    print(render_table(report))
    if args.json_output:
        write_json(report, args.json_output)
        print(f"machine-readable report written to {args.json_output}", file=sys.stderr)
    if args.baseline_out:
        write_baseline(report, args.baseline_out)
        print(f"baseline written to {args.baseline_out}", file=sys.stderr)
    if any(p.verdict == "UNREACHABLE" for p in postures):
        print("error: one or more targets were unreachable", file=sys.stderr)
        return 2
    return 0


def cmd_guard(args) -> int:
    baseline = load_baseline(args.baseline)
    specs = list(args.targets) or list(baseline["targets"])
    postures = [_assess(spec, args) for spec in specs]
    live = build_report(postures)
    print(render_table(live))
    regressions = diff_baseline(baseline, live)
    if regressions:
        print("POSTURE REGRESSIONS DETECTED:", file=sys.stderr)
        for r in regressions:
            print(
                f"  {r['target']}: {r['kind']} ({r['detail']})",
                file=sys.stderr,
            )
        return 1
    print("posture matches baseline; no regressions.")
    return 0


def cmd_list_groups(args) -> int:
    print(f"classification table: {TABLE_VERSION}")
    print(f"offer matrix cells: {', '.join(OFFER_MATRIX)}")
    print(f"{'CODEPOINT':<10} {'NAME':<22} {'CATEGORY':<10} {'FIPS REF'}")
    for e in sorted(iter_groups(), key=lambda g: (g.category.value, g.codepoint)):
        print(f"{e.codepoint:<10} {e.name:<22} {e.category.value:<10} {e.fips_ref or '-'}")
    return 0


def _add_probe_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--timeout", type=float, default=10.0, metavar="SECONDS",
        help="per-connection timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "--repeats", type=int, default=1, metavar="N",
        help="repeat the offer matrix N times per target to detect "
             "middlebox-induced variance (default: 1)",
    )
    parser.add_argument(
        "--no-chain-verify", action="store_true",
        help="classify the peer certificate's signature algorithm without "
             "validating the chain or hostname (for self-signed/private-CA "
             "endpoints); the auth verdict then reflects the signature "
             "algorithm only, not chain validity",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqposture",
        description=(
            "Live post-quantum TLS posture prober and downgrade-surface guard. "
            "Probes TLS 1.3 endpoints with a controlled offer matrix, reads the "
            "negotiated key-exchange group from wire bytes, and guards a "
            "recorded posture baseline in CI."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_probe = sub.add_parser(
        "probe", help="run the offer matrix against targets and report posture",
    )
    p_probe.add_argument(
        "targets", nargs="*", metavar="host[:port]",
        help="endpoint to probe (port defaults to 443)",
    )
    p_probe.add_argument(
        "--targets", dest="targets_file", metavar="FILE",
        help="target list file: JSON list of 'host[:port]' strings or a minimal "
             "YAML subset (one '- host:port' per line)",
    )
    p_probe.add_argument(
        "--json", dest="json_output", metavar="FILE",
        help="write the machine-readable posture report to FILE",
    )
    p_probe.add_argument(
        "--baseline-out", metavar="FILE",
        help="write a guard-comparable posture baseline to FILE",
    )
    _add_probe_flags(p_probe)
    p_probe.set_defaults(func=cmd_probe)

    p_guard = sub.add_parser(
        "guard",
        help="re-probe targets and diff against a stored baseline; "
             "exit nonzero on any posture regression",
    )
    p_guard.add_argument(
        "--baseline", required=True, metavar="FILE",
        help="baseline previously written by `pqposture probe --baseline-out`",
    )
    p_guard.add_argument(
        "targets", nargs="*", metavar="host[:port]",
        help="targets to guard (defaults to every target in the baseline)",
    )
    _add_probe_flags(p_guard)
    p_guard.set_defaults(func=cmd_guard)

    p_list = sub.add_parser(
        "list-groups", help="print the versioned classification table",
    )
    p_list.set_defaults(func=cmd_list_groups)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (TargetError, BaselineError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3


def entry() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    entry()
