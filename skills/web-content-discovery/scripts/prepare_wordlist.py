#!/usr/bin/env python3
import argparse
import collections
import hashlib
import json
import re
import urllib.parse
from pathlib import Path


def decoded(value):
    for _ in range(3):
        next_value = urllib.parse.unquote(value)
        if next_value == value:
            break
        value = next_value
    return value


def exclusion_reason(value):
    lowered = value.lower()
    if "?" in value:
        return "query-or-payload"
    if "#" in value:
        return "fragment"
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        return "control-character"

    normalized = decoded(lowered).replace("\\", "/")
    if "?" in normalized:
        return "query-or-payload"
    if "#" in normalized:
        return "fragment"
    if ".." in normalized:
        return "path-traversal-or-bypass"
    if re.search(r"(?:https?|file):|(?:^|/)evil\.com(?:/|$)", normalized):
        return "external-or-file-reference"
    if any(char in normalized for char in ("`", "${", "{{", "}}", "<", ">")):
        return "active-payload"
    if re.search(
        r"(?:^|/)(?:shutdown|restart|refresh|eval)(?:/|$)|"
        r"/exec/|bshservlet|bsh\.servlet|jmxinvokerservlet|ejbinvokerservlet",
        normalized,
    ):
        return "state-changing-or-execution"
    return None


def write_lines(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as output:
        for line in lines:
            output.write(line + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="保留原始词表，生成用于只读 Web 内容发现的保守候选清单。"
    )
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--excluded-output", type=Path)
    parser.add_argument("--stats-output", type=Path)
    args = parser.parse_args()

    source = args.source.resolve()
    destinations = [args.output.resolve()]
    destinations.extend(
        path.resolve()
        for path in (args.excluded_output, args.stats_output)
        if path is not None
    )
    if source in destinations:
        parser.error("输出文件不能覆盖原始词表")

    raw = source.read_bytes()
    candidates = []
    excluded = []
    seen = set()
    for raw_line in raw.decode("utf-8").splitlines():
        value = raw_line.strip()
        if not value:
            continue
        reason = exclusion_reason(value)
        if reason is not None:
            excluded.append((reason, value))
        elif value in seen:
            excluded.append(("duplicate", value))
        else:
            seen.add(value)
            candidates.append(value)

    write_lines(args.output, candidates)
    if args.excluded_output:
        write_lines(
            args.excluded_output,
            [f"{reason}\t{value}" for reason, value in excluded],
        )

    reason_counts = collections.Counter(reason for reason, _ in excluded)
    stats = {
        "source": source.name,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "source_entries": len(candidates) + len(excluded),
        "discovery_candidates": len(candidates),
        "excluded_total": len(excluded),
        "excluded": dict(sorted(reason_counts.items())),
    }
    rendered = json.dumps(stats, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.stats_output:
        args.stats_output.parent.mkdir(parents=True, exist_ok=True)
        with args.stats_output.open("w", encoding="utf-8", newline="\n") as output:
            output.write(rendered)
    print(rendered, end="")


if __name__ == "__main__":
    main()
