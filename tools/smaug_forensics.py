#!/usr/bin/env python3
"""Collect and analyze incident evidence from a SMAUG deployment."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable


LEVEL_IMMORTAL = 51
LEVEL_AVATAR = 50

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HOST_RE = re.compile(r"\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b")
IDENT_RE = re.compile(r"\[([^\s@\]]+)@([^\]]+)\]")
DESCRIPTOR_RE = re.compile(r"\bDescriptor:\s*(\d+)\b", re.IGNORECASE)
PORT_RE = re.compile(r"\bport[: ]+(\d+)\b", re.IGNORECASE)

TIMESTAMP_PATTERNS = (
    re.compile(r"\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}\b"),
    re.compile(r"\b[A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\s+\S+)?\s+\d{4}\b"),
    re.compile(r"\b[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"),
)

SUSPICIOUS_KEYWORDS = {
    "login": "login",
    "auth": "auth",
    "ban": "ban/deny",
    "deny": "ban/deny",
    "immhost": "immortal-host",
    "ipcompare": "ipcompare",
    "watch": "watch",
    "snoop": "snoop",
    "forceclose": "forceclose",
    "freeze": "freeze",
    "log all": "command-log",
    "exception": "exception",
    "hack": "suspicious",
    "illegal": "suspicious",
}


@dataclass
class PlayerRecord:
    account: str
    file_path: str
    last_modified_utc: str
    stored_site: str
    level: int | None
    trust: int | None
    clan: str
    council: str
    act_flags: str
    pcflags: str
    capability: str


@dataclass
class LogEvent:
    log_file: str
    line_number: int
    timestamp: str
    event_type: str
    account_matches: list[str]
    addresses: list[str]
    ident_user: str
    descriptor: str
    source_port: str
    raw_line: str


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Preserve evidence and generate a basic SMAUG incident report."
    )
    parser.add_argument(
        "--runtime-dir",
        required=True,
        help="SMAUG runtime data directory (the directory behind RUNDIR in mud.h, e.g. /opt/smaug/com/smaug).",
    )
    parser.add_argument(
        "--log-dir",
        help="Live SMAUG log directory. If omitted, derive it from --service-config or --runtime-dir when possible.",
    )
    parser.add_argument(
        "--service-config",
        help="Optional generated smaugd.conf file to read LOGDIR from.",
    )
    parser.add_argument(
        "--output-dir",
        help="Destination directory for the incident bundle. Defaults to ./smaug-incident-<timestamp>.",
    )
    parser.add_argument(
        "--players",
        nargs="*",
        default=[],
        help="Optional suspected player names to prioritize in the report.",
    )
    parser.add_argument(
        "--players-file",
        help="Optional file containing one suspected player name per line.",
    )
    return parser.parse_args()


def utc_now_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def sha256sum(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_service_config(path: Path) -> dict[str, str]:
    config: dict[str, str] = {}
    if not path.is_file():
        return config
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        config[key.strip()] = value.strip().strip('"')
    return config


def derive_log_dir(runtime_dir: Path, service_config: Path | None) -> Path | None:
    if service_config:
        config = parse_service_config(service_config)
        logdir = config.get("LOGDIR")
        if logdir:
            return Path(logdir)

    if runtime_dir.name == "smaug" and runtime_dir.parent.name == "com":
        return runtime_dir.parent.parent / "var" / "log" / "smaug"

    marker = f"{os.sep}com{os.sep}smaug"
    runtime_str = str(runtime_dir)
    if marker in runtime_str:
        prefix = runtime_str.split(marker, 1)[0]
        return Path(prefix) / "var" / "log" / "smaug"
    return None


def ensure_directory(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)


def copy_file(src: Path, dst: Path) -> bool:
    if not src.exists():
        return False
    ensure_directory(dst.parent)
    shutil.copy2(src, dst)
    return True


def copy_tree(src: Path, dst: Path) -> bool:
    if not src.exists():
        return False
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, copy_function=shutil.copy2)
    return True


def write_json(path: Path, payload: object) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")


def load_suspects(args: argparse.Namespace) -> list[str]:
    suspects = {name.strip() for name in args.players if name.strip()}
    if args.players_file:
        file_path = Path(args.players_file)
        if file_path.is_file():
            for line in file_path.read_text(encoding="utf-8", errors="replace").splitlines():
                name = line.strip()
                if name:
                    suspects.add(name)
    return sorted(suspects, key=str.lower)


def preserve_evidence(runtime_dir: Path, log_dir: Path | None, bundle_dir: Path) -> dict[str, object]:
    evidence_dir = bundle_dir / "evidence"
    runtime_snapshot = evidence_dir / "runtime"
    logs_snapshot = evidence_dir / "logs"
    core_snapshot = evidence_dir / "core"
    ensure_directory(evidence_dir)
    ensure_directory(core_snapshot)

    copied = []

    for src, dst in (
        (runtime_dir / "player", runtime_snapshot / "player"),
        (runtime_dir / "system", runtime_snapshot / "system"),
        (runtime_dir / "watch", runtime_snapshot / "watch"),
        (runtime_dir / "gods", runtime_snapshot / "gods"),
    ):
        if copy_tree(src, dst):
            copied.append({"source": str(src), "snapshot": str(dst), "kind": "directory"})

    if log_dir and copy_tree(log_dir, logs_snapshot):
        copied.append({"source": str(log_dir), "snapshot": str(logs_snapshot), "kind": "directory"})

    for src in (runtime_dir / "system" / "ban.lst", runtime_dir / "system" / "immortal.host"):
        if copy_file(src, runtime_snapshot / "system" / src.name):
            copied.append(
                {"source": str(src), "snapshot": str(runtime_snapshot / "system" / src.name), "kind": "file"}
            )

    core_patterns = ("core", "core.*", "*.core")
    core_sources = [runtime_dir]
    if log_dir:
        core_sources.extend([log_dir, log_dir.parent])

    seen_core: set[Path] = set()
    for root in core_sources:
        if not root.exists():
            continue
        for pattern in core_patterns:
            for candidate in root.glob(pattern):
                if candidate.is_file() and candidate not in seen_core:
                    seen_core.add(candidate)
                    target = core_snapshot / f"{candidate.parent.name}__{candidate.name}"
                    copy_file(candidate, target)
                    copied.append({"source": str(candidate), "snapshot": str(target), "kind": "core"})

    manifest = []
    for item in evidence_dir.rglob("*"):
        if not item.is_file():
            continue
        stat = item.stat()
        manifest.append(
            {
                "path": str(item.relative_to(bundle_dir)),
                "size": stat.st_size,
                "mtime_utc": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                "sha256": sha256sum(item),
            }
        )

    return {"copied": copied, "manifest": manifest}


def parse_player_file(path: Path) -> PlayerRecord:
    fields = {
        "Name": "",
        "Site": "",
        "Level": None,
        "Trust": None,
        "Clan": "",
        "Council": "",
        "Act": "",
        "Pcflags": "",
        "Flags": "",
    }
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        for key in ("Name", "Clan", "Council"):
            prefix = f"{key}         "
            if line.startswith(prefix) and line.endswith("~"):
                fields[key] = line[len(prefix) : -1].strip()
        if line.startswith("Site         "):
            fields["Site"] = line.split(None, 1)[1].strip()
        elif line.startswith("Level        "):
            fields["Level"] = safe_int(line.split(None, 1)[1])
        elif line.startswith("Trust        "):
            fields["Trust"] = safe_int(line.split(None, 1)[1])
        elif line.startswith("Act          "):
            fields["Act"] = line.split(None, 1)[1].strip()
        elif line.startswith("Pcflags      "):
            fields["Pcflags"] = line.split(None, 1)[1].strip()
        elif line.startswith("Flags        "):
            fields["Flags"] = line.split(None, 1)[1].strip()

    level = fields["Level"]
    trust = fields["Trust"]
    capability = infer_capability(level, trust)
    stat = path.stat()
    return PlayerRecord(
        account=fields["Name"] or path.name,
        file_path=str(path),
        last_modified_utc=datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
        stored_site=fields["Site"],
        level=level,
        trust=trust,
        clan=fields["Clan"],
        council=fields["Council"],
        act_flags=fields["Act"],
        pcflags=fields["Pcflags"] or fields["Flags"],
        capability=capability,
    )


def safe_int(value: str) -> int | None:
    try:
        return int(value.strip())
    except (TypeError, ValueError):
        return None


def infer_capability(level: int | None, trust: int | None) -> str:
    max_level = max(level or 0, trust or 0)
    if max_level >= LEVEL_IMMORTAL:
        return "immortal/admin"
    if max_level >= LEVEL_AVATAR:
        return "avatar/high-level player"
    return "player-level only"


def collect_player_records(player_root: Path, suspects: list[str]) -> list[PlayerRecord]:
    if not player_root.exists():
        return []

    suspect_set = {name.lower() for name in suspects}
    records = []
    for path in sorted(player_root.rglob("*")):
        if not path.is_file():
            continue
        if suspect_set and path.name.lower() not in suspect_set:
            continue
        records.append(parse_player_file(path))
    return records


def classify_event(line: str) -> str:
    lowered = line.lower()
    for keyword, event_type in SUSPICIOUS_KEYWORDS.items():
        if keyword in lowered:
            return event_type
    return "other"


def extract_timestamp(line: str) -> str:
    for pattern in TIMESTAMP_PATTERNS:
        match = pattern.search(line)
        if match:
            return match.group(0)
    return ""


def match_accounts(line: str, suspects: list[str], known_accounts: Iterable[str]) -> list[str]:
    matches = set()
    lowered = line.lower()
    for account in list(known_accounts) + list(suspects):
        if account and re.search(rf"\b{re.escape(account.lower())}\b", lowered):
            matches.add(account)
    return sorted(matches, key=str.lower)


def parse_log_file(path: Path, suspects: list[str], known_accounts: Iterable[str]) -> list[LogEvent]:
    events: list[LogEvent] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        event_type = classify_event(line)
        addresses = sorted(set(IPV4_RE.findall(line) + HOST_RE.findall(line)))
        account_matches = match_accounts(line, suspects, known_accounts)
        if event_type == "other" and not addresses and not account_matches:
            continue

        ident_match = IDENT_RE.search(line)
        descriptor_match = DESCRIPTOR_RE.search(line)
        port_match = PORT_RE.search(line)
        events.append(
            LogEvent(
                log_file=str(path),
                line_number=line_number,
                timestamp=extract_timestamp(line),
                event_type=event_type,
                account_matches=account_matches,
                addresses=addresses,
                ident_user=ident_match.group(1) if ident_match else "",
                descriptor=descriptor_match.group(1) if descriptor_match else "",
                source_port=port_match.group(1) if port_match else "",
                raw_line=line,
            )
        )
    return events


def collect_log_events(log_root: Path, suspects: list[str], known_accounts: Iterable[str]) -> list[LogEvent]:
    if not log_root.exists():
        return []
    events: list[LogEvent] = []
    for path in sorted(log_root.rglob("*")):
        if path.is_file():
            events.extend(parse_log_file(path, suspects, known_accounts))
    return events


def write_player_csv(path: Path, records: list[PlayerRecord]) -> None:
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            [
                "account",
                "last_modified_utc",
                "stored_site",
                "level",
                "trust",
                "capability",
                "clan",
                "council",
                "file_path",
            ]
        )
        for record in records:
            writer.writerow(
                [
                    record.account,
                    record.last_modified_utc,
                    record.stored_site,
                    record.level if record.level is not None else "",
                    record.trust if record.trust is not None else "",
                    record.capability,
                    record.clan,
                    record.council,
                    record.file_path,
                ]
            )


def write_events_json(path: Path, events: list[LogEvent]) -> None:
    payload = [
        {
            "log_file": event.log_file,
            "line_number": event.line_number,
            "timestamp": event.timestamp,
            "event_type": event.event_type,
            "account_matches": event.account_matches,
            "addresses": event.addresses,
            "ident_user": event.ident_user,
            "descriptor": event.descriptor,
            "source_port": event.source_port,
            "raw_line": event.raw_line,
        }
        for event in events
    ]
    write_json(path, payload)


def write_indicator_csv(path: Path, records: list[PlayerRecord], events: list[LogEvent]) -> None:
    indicators: dict[str, dict[str, object]] = defaultdict(
        lambda: {"indicator": "", "player_accounts": set(), "log_accounts": set(), "ident_users": set(), "events": 0}
    )

    for record in records:
        if record.stored_site and record.stored_site != "(Link-Dead)":
            entry = indicators[record.stored_site]
            entry["indicator"] = record.stored_site
            entry["player_accounts"].add(record.account)

    for event in events:
        for address in event.addresses:
            entry = indicators[address]
            entry["indicator"] = address
            entry["events"] += 1
            entry["log_accounts"].update(event.account_matches)
            if event.ident_user:
                entry["ident_users"].add(event.ident_user)

    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["indicator", "player_accounts", "log_accounts", "ident_users", "event_count"])
        for indicator in sorted(indicators):
            entry = indicators[indicator]
            writer.writerow(
                [
                    indicator,
                    ", ".join(sorted(entry["player_accounts"])),
                    ", ".join(sorted(entry["log_accounts"])),
                    ", ".join(sorted(entry["ident_users"])),
                    entry["events"],
                ]
            )


def build_incident_report(
    path: Path,
    suspects: list[str],
    records: list[PlayerRecord],
    events: list[LogEvent],
    evidence: dict[str, object],
) -> None:
    lines = [
        "# SMAUG Incident Report",
        "",
        "## Scope",
        "",
        f"- Suspected players: {', '.join(suspects) if suspects else 'all discovered players'}",
        f"- Evidence files hashed: {len(evidence['manifest'])}",
        f"- Copied artifacts: {len(evidence['copied'])}",
        "",
        "## Evidence preservation summary",
        "",
    ]

    for item in evidence["copied"]:
        lines.append(f"- {item['kind']}: `{item['source']}` -> `{item['snapshot']}`")

    lines.extend(["", "## Account timeline", ""])
    if not records:
        lines.append("- No matching player files were found in the preserved snapshot.")
    else:
        lines.append("| Account | Last modified (UTC) | Stored site/IP | Level | Trust | Capability |")
        lines.append("| --- | --- | --- | ---: | ---: | --- |")
        for record in records:
            lines.append(
                f"| {record.account} | {record.last_modified_utc} | {record.stored_site or '(none)'} | "
                f"{record.level if record.level is not None else ''} | "
                f"{record.trust if record.trust is not None else ''} | {record.capability} |"
            )

    lines.extend(["", "## Network origin findings", ""])
    if not events:
        lines.append("- No log lines with recognizable incident indicators were found in the copied logs.")
    else:
        lines.append("| Timestamp | Type | Accounts | Addresses | Ident | Port | Source |")
        lines.append("| --- | --- | --- | --- | --- | ---: | --- |")
        for event in events[:100]:
            lines.append(
                f"| {event.timestamp or '(unknown)'} | {event.event_type} | "
                f"{', '.join(event.account_matches) or '(none)'} | "
                f"{', '.join(event.addresses) or '(none)'} | "
                f"{event.ident_user or '(none)'} | {event.source_port or ''} | "
                f"{Path(event.log_file).name}:{event.line_number} |"
            )
        if len(events) > 100:
            lines.append("")
            lines.append(f"- {len(events) - 100} additional event lines were written to `analysis/network_events.json`.")

    lines.extend(
        [
            "",
            "## Capability assessment",
            "",
            "- `player-level only`: no immortal threshold found in preserved player data.",
            "- `avatar/high-level player`: avatar threshold reached, but not the immortal threshold.",
            "- `immortal/admin`: level or trust meets the codebase's immortal threshold.",
            "",
            "## Correlation guidance",
            "",
            "- Reuse the same indicator across the timeline CSV and indicator CSV to correlate alt accounts.",
            "- Treat ident usernames and source ports as supporting indicators, not standalone attribution proof.",
            "",
            "## Limitations",
            "",
            "- Persisted player files store one `Site` field; they do not preserve a separate durable current-device fingerprint.",
            "- The SMAUG protocol layer can detect client information live, but this codebase does not persist it for retroactive analysis.",
            "- Exact physical device identity and full activity history still depend on live logs, packet capture, or external host telemetry.",
            "",
        ]
    )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    args = parse_args()
    runtime_dir = Path(args.runtime_dir).expanduser().resolve()
    if not runtime_dir.exists():
        raise SystemExit(f"runtime directory does not exist: {runtime_dir}")

    service_config = Path(args.service_config).expanduser().resolve() if args.service_config else None
    log_dir = Path(args.log_dir).expanduser().resolve() if args.log_dir else derive_log_dir(runtime_dir, service_config)

    bundle_dir = (
        Path(args.output_dir).expanduser().resolve()
        if args.output_dir
        else Path.cwd() / f"smaug-incident-{utc_now_stamp()}"
    )
    ensure_directory(bundle_dir)
    analysis_dir = bundle_dir / "analysis"
    ensure_directory(analysis_dir)

    suspects = load_suspects(args)
    evidence = preserve_evidence(runtime_dir, log_dir, bundle_dir)

    runtime_snapshot = bundle_dir / "evidence" / "runtime"
    log_snapshot = bundle_dir / "evidence" / "logs"
    records = collect_player_records(runtime_snapshot / "player", suspects)
    known_accounts = [record.account for record in records]
    events = collect_log_events(log_snapshot, suspects, known_accounts)

    write_json(bundle_dir / "evidence" / "manifest.json", evidence["manifest"])
    write_player_csv(analysis_dir / "player_timeline.csv", records)
    write_events_json(analysis_dir / "network_events.json", events)
    write_indicator_csv(analysis_dir / "origin_indicators.csv", records, events)
    build_incident_report(analysis_dir / "incident_report.md", suspects, records, events, evidence)

    summary = {
        "bundle_dir": str(bundle_dir),
        "runtime_dir": str(runtime_dir),
        "log_dir": str(log_dir) if log_dir else "",
        "suspects": suspects,
        "player_records": len(records),
        "network_events": len(events),
        "copied_artifacts": len(evidence["copied"]),
    }
    write_json(bundle_dir / "analysis" / "summary.json", summary)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
