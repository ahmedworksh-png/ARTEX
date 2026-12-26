"""Command-line interface for offline ARTEX evidence ZIP verification."""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from enum import Enum
from typing import Sequence

from artex.evidence.verify import Outcome, VerifyLimits, verify_file


def _positive_integer(value: str) -> int:
    try:
        number = int(value, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="artex-verify-evidence",
        description=(
            "Verify internal consistency of an ARTEX findings evidence ZIP. "
            "A matching SHA-256 must come from an independent trusted channel."
        ),
    )
    parser.add_argument("archive", help="path to the findings ZIP archive")
    parser.add_argument(
        "--expected-sha256",
        default="",
        help="trusted SHA-256 of the exact ZIP bytes (64 hex digits, optional sha256: prefix)",
    )
    parser.add_argument("--max-archive-bytes", type=_positive_integer, default=1 << 30)
    parser.add_argument("--max-entries", type=_positive_integer, default=20_000)
    parser.add_argument("--max-manifest-bytes", type=_positive_integer, default=4 << 20)
    parser.add_argument("--max-expanded-bytes", type=_positive_integer, default=4 << 30)
    parser.add_argument(
        "--pretty",
        action="store_true",
        help="pretty-print the JSON result (default is compact JSON)",
    )
    return parser


def _json_result(result) -> dict:
    data = asdict(result)
    data["outcome"] = result.outcome.value
    data["pin"] = result.pin.value
    return data


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    limits = VerifyLimits(
        max_archive_bytes=args.max_archive_bytes,
        max_entries=args.max_entries,
        max_manifest_bytes=args.max_manifest_bytes,
        max_expanded_bytes=args.max_expanded_bytes,
    )
    result = verify_file(args.archive, args.expected_sha256, limits)
    print(
        json.dumps(
            _json_result(result),
            ensure_ascii=True,
            indent=2 if args.pretty else None,
            separators=None if args.pretty else (",", ":"),
        )
    )
    if result.outcome == Outcome.PASS:
        return 0
    if result.outcome == Outcome.NO_BOUND_TRAFFIC:
        return 3
    if result.outcome == Outcome.FAIL:
        return 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
