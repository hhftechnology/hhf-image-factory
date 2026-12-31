#!/usr/bin/env python3
"""Return one verified, local OCI build-context URI for a reviewed prerequisite."""
import argparse
import importlib.util
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location("promotion", Path(__file__).with_name("promotion-rehearsal.py"))
promotion = importlib.util.module_from_spec(spec)
spec.loader.exec_module(promotion)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--index-digest", required=True)
    parser.add_argument("--platform", required=True, choices=tuple(promotion.plan.RUNNERS))
    parser.add_argument("--layout", required=True, type=Path)
    args = parser.parse_args()
    entry = promotion.plan.select(args.target, args.sha)
    promotion.plan.verify_catalog(entry)
    promotion.need(args.platform in entry["platforms"], "dependency architecture not approved")
    print(promotion.dependency_context(args.layout, args.target, args.sha, args.index_digest, args.platform))

if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"Dependency context rejected: {error}", file=sys.stderr)
        sys.exit(1)
