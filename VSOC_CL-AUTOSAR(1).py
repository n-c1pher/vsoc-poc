#!/usr/bin/env python3
"""Decoded AUTOSAR IDS generator with file and Microsoft Sentinel outputs.

Examples:
  # File only
  python3 Brand_based_Event_Generator_Universal_MS.py --model-set all --output-mode file --example-count 10
  # Sentinel upload using the MS VSOC environment file
  python3 Brand_based_Event_Generator_Universal_MS.py --model-set all --output-mode sentinel --env-file /etc/vsoc-sentinel.env
  # Write JSONL and upload the same records
  python3 Brand_based_Event_Generator_Universal_MS.py --model-set all --output-mode both --output-dir ./output
"""

import argparse, json, logging, os, random, signal, sys, time, uuid
import urllib.error, urllib.parse, urllib.request
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

RUNNING = True
LOG = logging.getLogger("vsoc-autosar")


def stop_handler(*_):
    """Request graceful shutdown after SIGINT or SIGTERM."""
    global RUNNING
    RUNNING = False


signal.signal(signal.SIGINT, stop_handler)
signal.signal(signal.SIGTERM, stop_handler)

# -----------------------------------------------------------------------------
# Synthetic vehicle and AUTOSAR attack configuration
# -----------------------------------------------------------------------------

MODEL_SETS = {
    "tata": ["Nexon_EV", "Punch_EV", "Tiago_EV", "Harrier_EV", "Safari"],
    "mahindra": ["XUV3XO_EV", "BE6_EV", "XEV9e_EV"],
    "ms": ["eVitara", "Grand Vitara", "Baleno", "Invicto", "Brezza", "Fronx"]
}
BRAND_NAMES = {"tata": "Tata", "mahindra": "Mahindra", "ms": "Maruti Suzuki"}
FLEET_IDS = ["FLEET-IND-001", "FLEET-IND-002", "FLEET-IND-003"]
ATTACKS = {
    "VCA-011": ("OTA Update Poisoning", "CRITICAL", [93, 94, 5, 98]),
    "VCA-012": ("Rollback Protection Bypass", "HIGH", [93, 94]),
    "VCA-013": ("Partial OTA Injection", "CRITICAL", [93, 94, 99]),
    "VCA-014": ("In-Vehicle App Backdoor", "HIGH", [135, 131, 134, 133, 136, 65, 137]),
    "VCA-015": (
        "App Permission Escalation",
        "HIGH",
        [135, 131, 134, 133, 136, 65, 137],
    ),
    "VCA-018": ("Vehicle App Update Hijack", "HIGH", [93, 94]),
    "VCA-025": ("OTA Rate Abuse", "HIGH", [93, 94, 64, 61, 62, 48]),
    "VCA-075": ("USB Infotainment Compromise", "MEDIUM", [93, 94]),
    "VCA-076": ("Bluetooth Stack Exploitation", "HIGH", [93, 94, 15, 16, 17, 11, 12]),
    "VCA-077": ("Telematics FOTA Exploit", "CRITICAL", [93, 94]),
    "VCA-078": ("Cellular Signal Jamming", "HIGH", [64, 61, 62, 48]),
    "VCA-079": ("Voice Command Injection", "MEDIUM", [93, 94]),
}

EVENTS = {
    135: ("SEV_ACCESS_CONTROL_COM_IAM_ACCESS_DENIED", "CM", 1),
    131: ("SEV_ACCESS_CONTROL_FIREWALL_IAM_ACCESS_DENIED", "AP_SWS_Fw", 1),
    134: ("SEV_ACCESS_CONTROL_CRYPTO_IAM_ACCESS_DENIED", "CRYPT", 1),
    133: ("SEV_ACCESS_CONTROL_DM_IAM_ACCESS_DENIED", "DM", 1),
    136: ("SEV_ACCESS_CONTROL_IDSM_IAM_ACCESS_DENIED", "AIDSM", 1),
    65: ("SEV_ACCESS_CONTROL_PHM_IAM_ACCESS_DENIED", "PHM", 1),
    137: ("SEV_ACCESS_CONTROL_SM_IAM_ACCESS_DENIED", "SM", 1),
    93: ("SEV_SW_UPDATE_FAILED", "UCM", 1),
    94: ("SEV_SW_UPDATE_SUCCESS", "UCM", 1),
    64: ("SEV_FW_PACKET_BLOCKED_RATELIMIT", "CP_SWS_Fw/AP_SWS_Fw", 2),
    61: ("SEV_FW_PACKET_BLOCKED_TCP_MAXCONNECTIONS", "CP_SWS_Fw/AP_SWS_Fw", 2),
    62: ("SEV_FW_PACKET_BLOCKED_TCP_TIMEOUT", "CP_SWS_Fw/AP_SWS_Fw", 2),
    48: ("SEV_IDSM_TRAFFIC_LIMITATION_EXCEEDED", "IdsM/AIDSM", None),
    5: ("SEV_CERT_CHAIN_VERIFICATION_FAILED", "KeyM/CRYPT", 2),
    98: ("SEV_CERT_INSTALLED_BUT_INVALID", "KeyM", 1),
    99: ("SEV_EXEC_SW_COMPONENT_INTEGRITY_CHECK_FAILED", "EM/Crypto", 1),
    15: ("SEV_ETH_DROP_UNKNOWN_ETHERTYPE", "EthIf", 1),
    16: ("SEV_ETH_DROP_VLAN_DOUBLE_TAG", "EthIf", 1),
    17: ("SEV_ETH_DROP_INV_VLAN", "EthIf", 1),
    11: ("SEV_TCP_DROP_INV_DEST_PORT", "TcpIp", 1),
    12: ("SEV_UDP_DROP_INV_DEST_PORT", "TcpIp", 1),
}
ATTACK_SEQUENCE = list(ATTACKS)
EVENT_CURSOR = {x: 0 for x in ATTACKS}
VEHICLES = []


def utc_now():
    """Return the current UTC time in the event timestamp format."""
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def random_mac():
    """Generate a locally administered synthetic MAC address."""
    octets = [0x02] + [random.randrange(256) for _ in range(5)]
    return ":".join(f"{value:02X}" for value in octets)


def generate_vehicle_pool(model_set, count=100):
    """Generate unique synthetic vehicles for one OEM model set."""
    if model_set not in MODEL_SETS:
        raise ValueError(f"Unsupported model set: {model_set}")
    result = []
    brand = BRAND_NAMES[model_set]
    if model_set == "tata":
        vin_prefix = "SYNTATA"
    elif model_set == "mahindra":
        vin_prefix = "SYNMAHD"
    elif model_set == "ms":
        vin_prefix = "SYNMASU"
    else:
        vin_prefix = "SYNDVIN"
    for number in random.sample(range(1000000000, 9999999999), count):
        vin = f"{vin_prefix}{number:09d}"
        model = random.choice(MODEL_SETS[model_set])
        result.append(
            {
                "brand": brand,
                "vin": vin,
                "vehicle_id": f"{model.upper()}-DEMO-{vin[-3:]}",
                "model": model,
                "fleet_id": random.choice(FLEET_IDS),
                "ecu": random.choice(["TCU", "IVI", "CGW", "VCU"]),
            }
        )
    return result


def load_or_create_vehicle_pool(model_set, filename, count=100):
    """Load the persistent vehicle pool when available; generate and save 100 vehicles only when the file is missing or empty."""
    path = Path(filename) if filename else Path(f"vehicle_data_{model_set}.json")
    if path.is_file() and path.stat().st_size > 0:
        try:
            vehicles = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"Existing vehicle data file is non-empty but invalid JSON: {path}"
            ) from exc
        if not isinstance(vehicles, list) or not vehicles:
            raise RuntimeError(
                f"Existing vehicle data file must contain a non-empty JSON array: {path}"
            )
        brand = BRAND_NAMES[model_set]
        changed = False
        for vehicle in vehicles:
            if not vehicle.get("brand"):
                vehicle["brand"] = brand
                changed = True
        if changed:
            path.write_text(json.dumps(vehicles, indent=2), encoding="utf-8")
            LOG.info("Added Brand to existing vehicle inventory: %s", path)
        LOG.info("Reusing %s stored %s vehicles from %s", len(vehicles), brand, path)
        return vehicles, path
    vehicles = generate_vehicle_pool(model_set, count)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(vehicles, indent=2), encoding="utf-8")
    LOG.info("Generated and stored %s vehicles in %s", len(vehicles), path)
    return vehicles, path


def load_selected_vehicle_pools(model_set, data_dir, explicit_file, count=100):
    """Load one OEM pool or combine Tata and Mahindra pools for universal mode."""
    root = Path(data_dir)
    root.mkdir(parents=True, exist_ok=True)
    selected = list(MODEL_SETS) if model_set == "all" else [model_set]
    combined = []
    paths = []
    for current in selected:
        if explicit_file and model_set != "all":
            filename = explicit_file
        else:
            filename = root / f"vehicle_data_{current}.json"
        vehicles, path = load_or_create_vehicle_pool(current, filename, count)
        combined.extend(vehicles)
        paths.append(str(path))
    LOG.info(
        "Universal vehicle pool ready: %s vehicles across %s; files=%s",
        len(combined),
        ", ".join(BRAND_NAMES[x] for x in selected),
        ", ".join(paths),
    )
    return combined, paths


def decoded_ethernet_frame(vehicle):
    """Create decoded synthetic Ethernet/packet content for AUTOSAR context fields that explicitly define frame or packet data."""
    proto = random.choice(["TCP", "UDP"])
    length = random.randint(42, 54)
    return {
        "captured_length": length,
        "source_mac": random_mac(),
        "destination_mac": random_mac(),
        "ether_type": "0x0800",
        "network_protocol": "IPv4",
        "transport_protocol": proto,
        "source_ip": f"192.0.2.{random.randint(1,254)}",
        "destination_ip": "198.51.100.10",
        "source_port": random.randint(49152, 65535),
        "destination_port": random.choice([443, 30490, 13400]),
        "tcp_flags": random.choice(["SYN", "RST", "ACK"]) if proto == "TCP" else None,
        "vehicle_vin": vehicle["vin"],
    }


def build_context(event_id, vehicle):
    """Build only the context-data fields documented for the selected AUTOSAR security event. IAM UserId is populated with the vehicle VIN."""
    if event_id in {135, 131, 134, 133, 136, 65, 137}:
        return {"UserId": vehicle["vin"]}
    if event_id == 93:
        return {
            "Action": random.choice([1, 2, 3]),
            "ErrorCode": random.choice([1, 2, 4, 7, 255]),
            "Resolution": random.choice([1, 2, 3]),
            "SwName": random.choice(
                ["tcu_fota_agent", "telematics_core", "connectivity_stack"]
            ),
            "ReceivedSwVersion": random.choice(
                ["0.9.1-mal", "1.0.0-unsigned", "4.8.2-rollback"]
            ),
        }
    if event_id == 94:
        return {
            "Action": random.choice([1, 2, 3]),
            "SwName": random.choice(
                ["tcu_fota_agent", "telematics_core", "connectivity_stack"]
            ),
            "ReceivedSwVersion": random.choice(["1.0.1", "4.8.3", "7.2.0"]),
        }
    if event_id == 64:
        return {"MAC_Address": random_mac()}
    if event_id in {61, 62}:
        frame = decoded_ethernet_frame(vehicle)
        return {"Length": frame["captured_length"], "EthernetFrame": frame}
    if event_id in {5, 98}:
        certificate = "SYNTHETIC-CERT-" + uuid.uuid4().hex.upper()
        return {
            "CertError": random.choice([1, 2, 3, 4, 5, 6, 7, 255]),
            "Length": len(certificate),
            "Certificate": certificate,
        }
    if event_id == 99:
        return {
            "SWComponent": random.randint(1, 65535),
            "VerificationMode": random.choice([0, 1, 2, 3]),
        }
    if event_id in {15, 16, 17}:
        frame = decoded_ethernet_frame(vehicle)
        return {"Length": frame["captured_length"], "EthernetFrame": frame}
    if event_id in {11, 12}:
        packet = decoded_ethernet_frame(vehicle)
        return {"Length": packet["captured_length"], "ReceivedPacket": packet}
    if event_id == 48:
        return (
            {}
        )  # No standard event-specific context fields in supplied AUTOSAR document.
    raise ValueError(f"Unsupported event ID {event_id}")


def build_decoded_event(attack_id):
    """Select one mapped AUTOSAR event for an attack and build the decoded synthetic attack/event record."""
    name, severity, candidates = ATTACKS[attack_id]
    idx = EVENT_CURSOR[attack_id] % len(candidates)
    EVENT_CURSOR[attack_id] += 1
    event_id = candidates[idx]
    event_name, owner, version = EVENTS[event_id]
    vehicle = random.choice(VEHICLES)
    return {
        "timestamp": utc_now(),
        "data_classification": "synthetic_defensive_test_data",
        "environment": "lab",
        "attack_id": attack_id,
        "attack_name": name,
        "severity": severity,
        "detection_status": "alert",
        "vehicle": vehicle,
        "autosar_event": {
            "format": "decoded_AUTOSAR_security_event",
            "event_definition_id": event_id,
            "event_name": event_name,
            "owner_module": owner,
            "context_data_version": version,
            "count": random.randint(1, 20),
            "context_data": build_context(event_id, vehicle),
        },
    }


# -----------------------------------------------------------------------------
# MS VSOC / Microsoft Sentinel record preparation and ingestion helpers
# -----------------------------------------------------------------------------


def prepare_event_for_ingestion(decoded):
    """Convert a decoded AUTOSAR event into the MS VSOC/Microsoft Sentinel ingestion envelope."""
    v = decoded["vehicle"]
    a = decoded["autosar_event"]
    extra = dict(a)
    extra["brand"] = v.get("brand", "")
    record = {
        "TimeGenerated": decoded["timestamp"],
        "TestRunId": str(uuid.uuid4()),
        "SchemaVersion": "1.0",
        "Host": "vehicle-autosar-ids",
        "App": "autosar-idsm",
        "DataClassification": decoded["data_classification"],
        "Environment": decoded["environment"],
        "AttackId": decoded["attack_id"],
        "AttackName": decoded["attack_name"],
        "EventType": a["event_name"],
        "Severity": decoded["severity"],
        "TelemetrySource": a["owner_module"],
        "DetectionStatus": decoded["detection_status"],
        "VIN": v["vin"],
        "VehicleId": v["vehicle_id"],
        "Model": v["model"],
        "FleetId": v["fleet_id"],
        "ECU": v["ecu"],
        "ConfidenceScore": random.randint(88, 99),
        "IsSynthetic": True,
        "AdditionalFields": json.dumps(extra, separators=(",", ":")),
    }
    record["RawData"] = decoded
    return record


def load_env_file(filename):
    """Load KEY=VALUE settings from the MS VSOC environment file without embedding secrets in source code."""
    p = Path(filename)
    if not p.is_file():
        raise RuntimeError(f"Environment file not found: {p}")
    for line_no, raw in enumerate(p.read_text(encoding="utf-8-sig").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            raise RuntimeError(f"Invalid env line {line_no}: expected KEY=VALUE")
        key, value = map(str.strip, line.split("=", 1))
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        os.environ[key] = value


def required_env(name):
    """Read a required environment setting and fail fast when it is missing or empty."""
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(f"Required setting missing: {name}")
    return value


def acquire_token(tenant, client, secret):
    """Acquire a Microsoft Entra client-credentials access token for the Azure Monitor Logs Ingestion API."""
    url = f'https://login.microsoftonline.com/{urllib.parse.quote(tenant,safe="")}/oauth2/v2.0/token'
    data = urllib.parse.urlencode(
        {
            "client_id": client,
            "client_secret": secret,
            "scope": "https://monitor.azure.com/.default",
            "grant_type": "client_credentials",
        }
    ).encode()
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            result = json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        raise RuntimeError(
            f'Azure token request failed HTTP {exc.code}: {exc.read().decode(errors="replace")[:2000]}'
        ) from exc
    if "access_token" not in result:
        raise RuntimeError("Azure token response omitted access_token")
    return (
        result["access_token"],
        time.time() + int(result.get("expires_in", 3600)) - 300,
    )


def upload_batch(records, endpoint, dcr, stream, token, retries=4):
    """Upload one event batch to the configured Data Collection Rule stream with retry handling for transient failures."""
    parsed = urllib.parse.urlparse(endpoint)
    if parsed.scheme != "https" or not parsed.netloc:
        raise RuntimeError("LOGS_INGESTION_ENDPOINT must be a full HTTPS URL")
    url = f'{endpoint.rstrip("/")}/dataCollectionRules/{urllib.parse.quote(dcr,safe="")}/streams/{urllib.parse.quote(stream,safe="")}?api-version=2023-01-01'
    payload = json.dumps(records, separators=(",", ":")).encode()
    for attempt in range(retries):
        req = urllib.request.Request(
            url,
            data=payload,
            method="POST",
            headers={
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
                "x-ms-client-request-id": str(uuid.uuid4()),
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=60) as response:
                return response.status
        except urllib.error.HTTPError as exc:
            body = exc.read().decode(errors="replace")
            if exc.code not in (408, 429, 500, 502, 503, 504) or attempt == retries - 1:
                raise RuntimeError(
                    f"Logs Ingestion API failed HTTP {exc.code}:{body[:3000]}"
                ) from exc
        except urllib.error.URLError as exc:
            if attempt == retries - 1:
                raise RuntimeError(f"Network upload error: {exc}") from exc
        time.sleep(min(2**attempt, 30) + random.random())


def save_failed_batch(records, directory):
    """Persist a failed Sentinel batch to disk so generated data is not silently lost."""
    p = Path(directory)
    p.mkdir(parents=True, exist_ok=True)
    f = p / f"failed_{datetime.now():%Y%m%d_%H%M%S}_{uuid.uuid4().hex[:8]}.json"
    f.write_text(json.dumps(records, indent=2), encoding="utf-8")
    return f


# -----------------------------------------------------------------------------
# Command-line interface and main execution workflow
# -----------------------------------------------------------------------------


def parse_args():
    """Define and parse all supported command-line arguments."""
    p = argparse.ArgumentParser(
        description="Decoded AUTOSAR IDS generator with MS VSOC Sentinel and file workflows."
    )
    p.add_argument(
        "--model-set",
        choices=["all"] + sorted(MODEL_SETS),
        default="all",
        help="OEM selection; default all sends mixed Tata and Mahindra events",
    )
    p.add_argument(
        "--output-mode",
        choices=["file", "sentinel", "both", "stdout"],
        default="sentinel",
    )
    p.add_argument(
        "--env-file",
        default=str(BASE_DIR / "vsoc-sentinel.env"),
    )
    p.add_argument(
        "--vehicle-data-file",
        default="",
        help="Optional inventory file for tata-only or mahindra-only mode",
    )
    p.add_argument(
        "--vehicle-data-dir",
        default=str(BASE_DIR / "vehicle-data"),
        help="Inventory directory used by universal all mode",
    )
    p.add_argument(
        "--file-record-format",
        choices=["decoded", "ms-vsoc"],
        default="decoded",
        help="Shape written to file/stdout. decoded matches the attached example; ms-vsoc writes the Sentinel envelope.",
    )
    p.add_argument(
        "--output-dir",
        default=str(BASE_DIR / "output"),
    )
    p.add_argument("--file-prefix", default="decoded_autosar_events")
    p.add_argument("--min-eps", type=int, default=1)
    p.add_argument("--max-eps", type=int, default=1)
    p.add_argument("--duration-seconds", type=int, default=0)
    p.add_argument("--example-count", type=int, default=0)
    p.add_argument("--batch-size", type=int, default=10)
    p.add_argument("--flush-seconds", type=int, default=5)
    p.add_argument("--spool-dir", default=str(BASE_DIR / "spool"))
    p.add_argument("--seed", type=int, default=235345)
    return p.parse_args()


def main():
    """Run the MS VSOC workflow: generate decoded attack logs in the attached example shape for file/stdout while retaining the MS VSOC envelope for Sentinel ingestion."""
    global VEHICLES
    args = parse_args()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        stream=sys.stdout,
        force=True,
    )
    if args.min_eps < 1 or args.max_eps < args.min_eps:
        raise RuntimeError("Require 1 <= min-eps <= max-eps")
    if (
        min(args.duration_seconds, args.example_count) < 0
        or args.batch_size < 1
        or args.flush_seconds < 1
    ):
        raise RuntimeError("Invalid duration, count, batch size, or flush interval")
    if args.seed is not None:
        random.seed(args.seed)
    VEHICLES, vehicle_data_paths = load_selected_vehicle_pools(
        args.model_set, args.vehicle_data_dir, args.vehicle_data_file, 100
    )
    use_file = args.output_mode in ("file", "both")
    use_sentinel = args.output_mode in ("sentinel", "both")
    use_stdout = args.output_mode == "stdout"
    fh = None
    if use_file:
        out = Path(args.output_dir)
        out.mkdir(parents=True, exist_ok=True)
        path = out / f"{args.file_prefix}_{datetime.now():%Y%m%d_%H%M%S}.jsonl"
        fh = path.open("a", encoding="utf-8", buffering=1)
        LOG.info("File output: %s", path)
    token = None
    expiry = 0
    endpoint = dcr = stream = tenant = client = secret = None
    if use_sentinel:
        load_env_file(args.env_file)
        tenant = required_env("AZURE_TENANT_ID")
        client = required_env("AZURE_CLIENT_ID")
        secret = required_env("AZURE_CLIENT_SECRET")
        endpoint = required_env("LOGS_INGESTION_ENDPOINT")
        dcr = required_env("DCR_IMMUTABLE_ID")
        stream = required_env("DCR_STREAM_NAME")
        token, expiry = acquire_token(tenant, client, secret)
    batch = []
    started = last_flush = time.monotonic()
    total = attack_index = 0
    try:
        while RUNNING and (
            not args.duration_seconds
            or time.monotonic() - started < args.duration_seconds
        ):
            if args.example_count and total >= args.example_count:
                break
            tick = time.monotonic()
            count = (
                1 if args.example_count else random.randint(args.min_eps, args.max_eps)
            )
            for _ in range(count):
                if args.example_count and total >= args.example_count:
                    break
                decoded = build_decoded_event(
                    ATTACK_SEQUENCE[attack_index % len(ATTACK_SEQUENCE)]
                )
                attack_index += 1
                record = prepare_event_for_ingestion(decoded)
                total += 1

                # The attached example stores one decoded AUTOSAR attack object per line.
                # The optional ms-vsoc form is retained for local troubleshooting of the
                # exact envelope sent to Microsoft Sentinel.
                local_record = (
                    decoded if args.file_record_format == "decoded" else record
                )
                line = json.dumps(local_record, separators=(",", ":"))

                if fh:
                    fh.write(line + "\n")
                if use_stdout:
                    print(line, flush=True)
                if use_sentinel:
                    batch.append(record)
            if (
                use_sentinel
                and batch
                and (
                    len(batch) >= args.batch_size
                    or time.monotonic() - last_flush >= args.flush_seconds
                )
            ):
                if time.time() >= expiry:
                    token, expiry = acquire_token(tenant, client, secret)
                sending = list(batch)
                try:
                    status = upload_batch(sending, endpoint, dcr, stream, token)
                    LOG.info("Uploaded %s events; HTTP %s", len(sending), status)
                    batch.clear()
                except Exception:
                    saved = save_failed_batch(sending, args.spool_dir)
                    LOG.exception("Upload failed; batch saved to %s", saved)
                    raise
                last_flush = time.monotonic()
            if not args.example_count:
                time.sleep(max(0, 1 - (time.monotonic() - tick)))
    finally:
        if use_sentinel and batch:
            try:
                if time.time() >= expiry:
                    token, expiry = acquire_token(tenant, client, secret)
                LOG.info(
                    "Final upload HTTP %s",
                    upload_batch(batch, endpoint, dcr, stream, token),
                )
            except Exception as exc:
                LOG.exception(
                    "Final upload failed; saved to %s: %s",
                    save_failed_batch(batch, args.spool_dir),
                    exc,
                )
        if fh:
            fh.close()
        LOG.info("Stopped; total generated=%s", total)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        LOG.info("Interrupted")
    except Exception as error:
        LOG.error("%s", error)
        sys.exit(1)
