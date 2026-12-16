#!/usr/bin/env python3
"""Standalone, customer-neutral SYNTHETIC Automotive IdsM forensic telemetry generator.

Matches the AutomotiveIdsM_CL field contract used by the original VSOC
forensics workbook. Does NOT write evidence to S3/WORM, run Flink/Redis,
perform SOAR actions, or establish a forensic chain of custody.

Example:
  python3 VSOC_AutomotiveIdsM_Forensic_Generator.py --output-mode file --example-count 80
  python3 VSOC_AutomotiveIdsM_Forensic_Generator.py --output-mode sentinel --example-count 80
  python3 VSOC_AutomotiveIdsM_Forensic_Generator.py --output-mode both --duration-seconds 60

Environment file (default: script directory/vsoc-forensics.env):
  AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET,
  LOGS_INGESTION_ENDPOINT, DCR_IMMUTABLE_ID
Optional: DCR_STREAM_NAME (defaults to Custom-AutomotiveIdsM)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import random
import signal
import sys
import time
import uuid
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
LOG = logging.getLogger("vsoc_forensic_generator")
RUNNING = True
STREAM = "Custom-AutomotiveIdsM"


def stop(_sig, _frame):
    global RUNNING
    RUNNING = False


for sig in (signal.SIGINT, signal.SIGTERM):
    signal.signal(sig, stop)

# Scenario coverage is deterministic; event context and vehicle selection are varied.
SCENARIOS = [
    ("SEV_CAN_MESSAGE_INJECTION", "CAN_GW", "CGW", "CRITICAL", "ASIL-D", "PUBLIC_ROAD", "CAN injection", "T0837"),
    ("SEV_DIAGNOSTIC_AUTH_FAILURE", "DIAG_ECU", "ECU-DIAG", "HIGH", "ASIL-C", "AUTHORIZED_DEALER", "Unauthorized diagnostics", "T1110"),
    ("SEV_SW_INTEGRITY_CHECK_FAILED", "OTA_MGR", "OTA", "CRITICAL", "ASIL-D", "PUBLIC_CHARGER", "OTA integrity", "T1195"),
    ("SEV_CERT_VALIDATION_FAILED", "KEY_MGR", "KEYM", "HIGH", "ASIL-C", "PUBLIC_ROAD", "Certificate failure", "T1553"),
    ("SEV_V2X_REPLAY_DETECTED", "V2X_ECU", "V2X", "HIGH", "ASIL-B", "PUBLIC_ROAD", "V2X replay", "T1204"),
    ("SEV_IDS_ANOMALY", "IDS_ECU", "IDS", "MEDIUM", "ASIL-B", "ASSEMBLY_PLANT", "IDS anomaly", "T1071"),
    ("SEV_FIREWALL_PACKET_DROP", "NET_GW", "TCU", "LOW", "QM", "PUBLIC_ROAD", "Network policy", "T1090"),
    ("SEV_ECU_PROGRAMMING_DENIED", "ECU_CTRL", "VCU", "CRITICAL", "ASIL-D", "AUTHORIZED_DEALER", "ECU programming", "T1542"),
    ("SEV_TELEMATICS_AUTH_FAILURE", "TCU", "TCU", "HIGH", "ASIL-C", "PUBLIC_CHARGER", "Telematics identity", "T1078"),
    ("SEV_BMS_SECURITY_EVENT", "BMS_ECU", "BMS", "MEDIUM", "ASIL-C", "ASSEMBLY_PLANT", "Battery security", "T1499"),
    ("SEV_GPS_SPOOFING", "GNSS_ECU", "GNSS", "HIGH", "ASIL-B", "PUBLIC_ROAD", "GNSS spoofing", "T1204"),
    ("SEV_NORMAL_SECURITY_HEARTBEAT", "IDS_ECU", "IDS", "INFORMATIONAL", "QM", "ASSEMBLY_PLANT", "Routine monitoring", ""),
]
MODELS = [f"Model_{i}" for i in range(1, 6)]
GEARS = ("P", "N", "D", "R")


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def timestamp(dt: datetime) -> str:
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def load_env_file(path: Path) -> None:
    if not path.is_file():
        raise FileNotFoundError(f"Environment file not found: {path}")
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            raise ValueError("Malformed environment entry (expected KEY=VALUE)")
        key, value = line.split("=", 1)
        key = key.strip()
        if not key.isidentifier():
            raise ValueError("Invalid environment variable name")
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


def required(key: str) -> str:
    value = os.environ.get(key, "").strip()
    if not value:
        raise RuntimeError(f"Missing required environment variable: {key}")
    return value


def access_token(tenant: str, client: str, secret: str) -> tuple[str, float]:
    url = f"https://login.microsoftonline.com/{urllib.parse.quote(tenant, safe='')}/oauth2/v2.0/token"
    body = urllib.parse.urlencode({
        "client_id": client, "client_secret": secret,
        "scope": "https://monitor.azure.com/.default", "grant_type": "client_credentials"
    }).encode("utf-8")
    request = urllib.request.Request(url, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"}, method="POST")
    with urllib.request.urlopen(request, timeout=30) as response:
        result = json.load(response)
    return result["access_token"], time.time() + int(result.get("expires_in", 3600)) - 120


def upload(records: list[dict], endpoint: str, dcr: str, stream: str, token: str, retries: int = 3) -> int:
    url = (endpoint.rstrip("/") + "/dataCollectionRules/" + urllib.parse.quote(dcr, safe="")
           + "/streams/" + urllib.parse.quote(stream, safe="") + "?api-version=2023-01-01")
    payload = json.dumps(records, separators=(",", ":")).encode("utf-8")
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=payload, headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json"
        }, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=60) as response:
                return response.status
        except urllib.error.HTTPError as exc:
            if exc.code not in (408, 429, 500, 502, 503, 504) or attempt == retries:
                # Do not log credentials or bearer tokens.
                detail = exc.read(1000).decode("utf-8", "replace")
                raise RuntimeError(f"Ingestion HTTP {exc.code}: {detail}") from exc
            delay = min(2 ** attempt, 20)
            LOG.warning("Transient ingestion HTTP %s; retrying in %ss", exc.code, delay)
            time.sleep(delay)
        except (TimeoutError, urllib.error.URLError):
            if attempt == retries:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise RuntimeError("Ingestion retry budget exhausted")


def vehicle_pool(size: int, seed: int) -> list[dict]:
    """Independent stable synthetic fleet, deliberately NOT joined to AUTOSAR/Universal."""
    pool = []
    for i in range(size):
        vin = f"SYNFORENSIC{i + 1:08d}"
        pool.append({
            "VinHash": hashlib.md5(f"synthetic-forensic-demo:{seed}:{vin}".encode()).hexdigest(),
            "VehicleModel": MODELS[i % len(MODELS)],
            "VehicleId": f"FORENSIC-VEH-{i + 1:05d}",
        })
    return pool


def event(index: int, fleet: list[dict], rng: random.Random, run_id: str) -> dict:
    # Round-robin scenarios, with repeated vehicles so single-VIN timelines are populated.
    name, ecu, ecu_id, severity, asil, zone, category, technique = SCENARIOS[index % len(SCENARIOS)]
    vehicle = fleet[(index // len(SCENARIOS) + index % 7) % len(fleet)]
    current = now_utc()
    skew = round(rng.uniform(0.05, 3.9), 3)
    speed = round(rng.uniform(10, 120), 1) if zone == "PUBLIC_ROAD" else round(rng.uniform(0, 15), 1)
    critical = severity == "CRITICAL"
    suppressed = rng.randint(4, 35) if critical else rng.randint(1, 10)
    # SuppressedCount is simulated raw-event-equivalent count, NOT actual archived frames.
    payload = bytes(rng.getrandbits(8) for _ in range(16)).hex().upper()
    risk_base = {"CRITICAL": 90, "HIGH": 72, "MEDIUM": 48, "LOW": 24, "INFORMATIONAL": 8}[severity]
    composite = critical and index % 3 == 0
    return {
        "TimeGenerated": timestamp(current),
        "VehicleRtcTime": timestamp(current - timedelta(seconds=skew)),
        "VinHash": vehicle["VinHash"],
        "VehicleId": vehicle["VehicleId"],
        "Brand": "Brand_Name",
        "VehicleModel": vehicle["VehicleModel"],
        "Severity": severity,
        "SpeedKph": speed,
        "GearPosition": "D" if speed > 5 else rng.choice(GEARS),
        "ChargingState": "CHARGING" if zone == "PUBLIC_CHARGER" and speed <= 5 else "NOT_CHARGING",
        "EcuName": ecu,
        "EcuId": ecu_id,
        "GeofenceZone": zone,
        "IdsmEventName": name,
        "RxswinVersion": f"RXSWIN-{1 + index % 3}.{index % 5}.0",
        "AsilLevel": asil,
        "AutomotiveRiskScore": min(100, risk_base + rng.randint(-5, 8)),
        "ContextDataHex": payload,
        "SuppressedCount": suppressed,
        "ClockSkewSec": skew,
        "CompositeKillChain": composite,
        "CorrelatedCloudSourceIp": f"192.0.2.{1 + index % 200}" if composite else "",
        "SoarActionStatus": "SIMULATED_PENDING" if critical else "NOT_TRIGGERED",
        "RegulatoryTags": "SIMULATED_UNECE_R155;SIMULATED_AIS189" if critical else "SIMULATED_UNECE_R155",
        "AttackCategory": category,
        "MitreTechnique": technique,
        "SyntheticData": True,
        "EvidenceStorageStatus": "NOT_STORED",
        "ProcessingLayer": "SIMULATED_ONLY",
        "GeneratorRunId": run_id,
        "EventId": str(uuid.uuid4()),
    }


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output-mode", choices=("file", "sentinel", "both", "stdout"), default="file")
    parser.add_argument("--env-file", type=Path, default=BASE_DIR / "vsoc-forensics.env")
    parser.add_argument("--output-dir", type=Path, default=BASE_DIR / "output")
    parser.add_argument("--spool-dir", type=Path, default=BASE_DIR / "spool")
    parser.add_argument("--example-count", type=int, default=0, help="0 = unlimited; stop with Ctrl+C or --duration-seconds")
    parser.add_argument("--duration-seconds", type=int, default=0)
    parser.add_argument("--batch-size", type=int, default=10)
    parser.add_argument("--flush-seconds", type=int, default=5)
    parser.add_argument("--min-eps", type=int, default=1)
    parser.add_argument("--max-eps", type=int, default=1)
    parser.add_argument("--fleet-size", type=int, default=20)
    parser.add_argument("--seed", type=int, default=235345)
    parser.add_argument("--stream-name", default=None)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if (args.example_count < 0 or args.duration_seconds < 0 or args.batch_size < 1
            or args.flush_seconds < 1 or args.fleet_size < 1
            or args.min_eps < 1 or args.max_eps < args.min_eps):
        raise ValueError("Invalid event count, duration, batch, fleet, flush, or EPS")
    rng = random.Random(args.seed)
    fleet = vehicle_pool(args.fleet_size, args.seed)
    run_id = str(uuid.uuid4())
    send = args.output_mode in ("sentinel", "both")
    save = args.output_mode in ("file", "both")
    tenant = client = secret = endpoint = dcr = token = ""
    expiry = 0.0
    if send:
        load_env_file(args.env_file)
        tenant, client, secret = required("AZURE_TENANT_ID"), required("AZURE_CLIENT_ID"), required("AZURE_CLIENT_SECRET")
        endpoint, dcr = required("LOGS_INGESTION_ENDPOINT"), required("DCR_IMMUTABLE_ID")
        token, expiry = access_token(tenant, client, secret)
    stream = args.stream_name or os.environ.get("DCR_STREAM_NAME", STREAM)
    output = None
    if save:
        args.output_dir.mkdir(parents=True, exist_ok=True)
        output = (args.output_dir / "vsoc_automotive_idsm.jsonl").open("a", encoding="utf-8")
    pending: list[dict] = []
    last_flush = time.monotonic()
    started = time.monotonic()
    total = 0

    def flush() -> None:
        nonlocal token, expiry, last_flush
        if not pending or not send:
            return
        if time.time() >= expiry:
            token, expiry = access_token(tenant, client, secret)
        try:
            code = upload(pending, endpoint, dcr, stream, token)
        except Exception:
            args.spool_dir.mkdir(parents=True, exist_ok=True)
            path = args.spool_dir / f"forensic_failed_{run_id}_{total:08d}.json"
            path.write_text(json.dumps(pending, indent=2), encoding="utf-8")
            try:
                path.chmod(0o600)
            except OSError:
                pass
            LOG.error("Failed upload saved to %s; stopped to avoid silent loss", path)
            raise
        LOG.info("Uploaded %s synthetic forensic records; HTTP %s", len(pending), code)
        pending.clear()
        last_flush = time.monotonic()

    LOG.info("Started synthetic AutomotiveIdsM generator; fleet=%s stream=%s", len(fleet), stream)
    try:
        while RUNNING and (not args.duration_seconds or time.monotonic() - started < args.duration_seconds):
            if args.example_count and total >= args.example_count:
                break
            tick = time.monotonic()
            amount = 1 if args.example_count else rng.randint(args.min_eps, args.max_eps)
            for _ in range(amount):
                if args.example_count and total >= args.example_count:
                    break
                record = event(total, fleet, rng, run_id)
                total += 1
                if output:
                    output.write(json.dumps(record, separators=(",", ":")) + "\n")
                if args.output_mode == "stdout":
                    print(json.dumps(record, separators=(",", ":")), flush=True)
                if send:
                    pending.append(record)
                    if len(pending) >= args.batch_size:
                        flush()
            if send and pending and time.monotonic() - last_flush >= args.flush_seconds:
                flush()
            if not args.example_count:
                time.sleep(max(0, 1 - (time.monotonic() - tick)))
    finally:
        try:
            if pending:
                flush()
        finally:
            if output:
                output.close()
            LOG.info("Stopped; generated=%s", total)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        LOG.error("Generator failed: %s", exc)
        sys.exit(1)
