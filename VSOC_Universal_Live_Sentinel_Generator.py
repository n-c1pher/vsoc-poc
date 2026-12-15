#!/usr/bin/env python3
"""Continuous synthetic VSOC log generator for 12 Splunk sourcetypes.

This is self-contained. It maintains a
shared synthetic fleet, evolves vehicle state, generates fresh values, injects
controlled anomalies, and writes headerless CSV logs matching the exported
sourcetype field order.

Example:
  python3 vsoc_continuous_multisourcetype_generator.py \
    --output-dir /opt/vsoc-demo/output --anomaly-percent 7 --no-stdout
"""

from __future__ import annotations
import argparse, csv, hashlib, ipaddress, math, random, secrets, signal, string, sys, time
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Callable, Dict, List, Optional, TextIO

RUNNING = True


def stop_handler(signum, frame):
    global RUNNING
    RUNNING = False


signal.signal(signal.SIGINT, stop_handler)
signal.signal(signal.SIGTERM, stop_handler)

MODEL_SETS = {
    "Tata": ["Nexon_EV", "Punch_EV", "Tiago_EV", "Harrier_EV", "Safari"],
    "Mahindra": ["XUV3XO_EV", "BE6_EV", "XEV9e_EV"],
    "MS": ["eVitara", "Grand Vitara", "Baleno", "Invicto", "Brezza", "Fronx"]
}
MODELS = sorted({m for models in MODEL_SETS.values() for m in models})
CITIES = {
    "Bangalore": (12.9716, 77.5946),
    "Mumbai": (19.0760, 72.8777),
    "Pune": (18.5204, 73.8567),
    "Delhi": (28.6139, 77.2090),
    "Chennai": (13.0827, 80.2707),
    "Hyderabad": (17.3850, 78.4867),
    "Kolkata": (22.5726, 88.3639),
    "Kochi": (9.9312, 76.2673),
    "Coimbatore": (11.0168, 76.9558),
    "Ahmedabad": (23.0225, 72.5714),
}
ECUS = ["BCM", "BMS", "TCU", "ADAS_ECU", "GATEWAY", "CLUSTER_ECU", "POWERTRAIN_ECU"]
SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def clamp(v, lo, hi):
    return max(lo, min(hi, v))


def chance(p):
    return random.random() < p


def rid(prefix, digits=6):
    return f"{prefix}-{random.randint(10**(digits-1), 10**digits-1)}"


def hexstr(n):
    return secrets.token_hex((n + 1) // 2)[:n].upper()


def sha256_text():
    return secrets.token_hex(32)


def fw():
    return f"v{random.randint(2,4)}.{random.randint(0,9)}.{random.randint(0,99)}"


def public_ip():
    while True:
        ip = ipaddress.IPv4Address(random.randint(1, 2**32 - 2))
        if not (ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_reserved):
            return str(ip)


def private_ip():
    return f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(2,254)}"


def ts():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def epoch():
    return int(time.time())


def past_ts(minutes):
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).strftime(
        "%Y-%m-%d %H:%M:%S.%f"
    )[:-3]


def csvline(values):
    from io import StringIO

    b = StringIO()
    csv.writer(b, lineterminator="").writerow(values)
    return b.getvalue()


@dataclass
class Vehicle:
    brand: str
    vehicle_id: str
    vin: str
    model: str
    reg_number: str
    city: str
    driver_id: str
    lat: float
    lon: float
    speed: float
    heading: float
    altitude: float
    odometer: float
    soc: float
    soh: float
    voltage: float
    engine_temp: float
    rpm: int
    ignition: str
    firmware: str
    charge_cycles: int
    trip_id: str = field(default_factory=lambda: rid("TRP"))
    can_counter: int = 0


def make_vin():
    return "MAT" + "".join(random.choices(string.ascii_uppercase + string.digits, k=14))


def make_reg(city):
    prefix = {
        "Bangalore": "KA",
        "Mumbai": "MH",
        "Pune": "MH",
        "Delhi": "DL",
        "Chennai": "TN",
        "Hyderabad": "TS",
        "Kolkata": "WB",
        "Kochi": "KL",
        "Coimbatore": "TN",
        "Ahmedabad": "GJ",
    }[city]
    return f"{prefix}{random.randint(1,99):02d}{random.choice(string.ascii_uppercase)}{random.choice(string.ascii_uppercase)}{random.randint(1000,9999)}"


def build_fleet(n):
    fleet = []
    for i in range(1, n + 1):
        city = random.choice(list(CITIES))
        lat, lon = CITIES[city]
        brand = random.choice(list(MODEL_SETS))
        model = random.choice(MODEL_SETS[brand])
        ev = model.endswith("_EV")
        if brand == "Tata":
            prefix = "TATA"
            vin_prefix = "SYNTATA"
        elif brand == "Mahindra":
            prefix = "MAH"
            vin_prefix = "SYNMAHD"
        elif brand == "MS":
            prefix = "MS"
            vin_prefix = "SYNMASU"
        else:
            prefix = "SYN"
            vin_prefix = "SYNDVIN"
        vin = vin_prefix + "".join(
            random.choices(string.ascii_uppercase + string.digits, k=10)
        )
        fleet.append(
            Vehicle(
                brand,
                f"{prefix}-VH-{i:04d}",
                vin,
                model,
                make_reg(city),
                city,
                f"DRV{random.randint(1000,9999)}",
                lat + random.uniform(-0.15, 0.15),
                lon + random.uniform(-0.15, 0.15),
                random.uniform(0, 70),
                random.uniform(0, 359),
                random.uniform(5, 900),
                random.uniform(1000, 120000),
                random.uniform(25, 95),
                random.uniform(82, 100),
                random.uniform(340, 415) if ev else random.uniform(12, 14.8),
                random.uniform(65, 95),
                random.randint(0, 4500),
                random.choice(["ON", "ON", "ON", "OFF"]),
                fw(),
                random.randint(20, 800),
            )
        )
    return fleet


def evolve(v: Vehicle):
    if chance(0.02):
        v.ignition = "OFF" if v.ignition == "ON" else "ON"
        v.trip_id = rid("TRP")
    if v.ignition == "ON":
        v.speed = clamp(v.speed + random.gauss(0, 5), 0, 125)
        v.heading = (v.heading + random.gauss(0, 4)) % 360
        km = v.speed / 3600
        v.odometer += km
        rad = math.radians(v.heading)
        v.lat += math.cos(rad) * km / 111
        v.lon += math.sin(rad) * km / (111 * max(0.2, math.cos(math.radians(v.lat))))
        v.rpm = int(clamp(v.speed * 45 + random.gauss(500, 250), 650, 6200))
        v.engine_temp = clamp(v.engine_temp + random.gauss(0, 0.6), 60, 118)
        if v.model.endswith("_EV"):
            v.soc = clamp(v.soc - km * 0.05, 2, 100)
    else:
        v.speed = 0
        v.rpm = 0


def common(v):
    return [ts(), epoch(), v.vehicle_id, v.vin, v.model]


def anomaly(pct):
    return chance(pct / 100.0)


def gen_telematics(v, p):
    evolve(v)
    bad = anomaly(p)
    ev = (
        random.choice(["NORMAL", "NORMAL", "NORMAL", "HARSH_BRAKING", "OVERSPEED"])
        if bad
        else "NORMAL"
    )
    speed = random.uniform(125, 170) if ev == "OVERSPEED" else v.speed
    threat = "UNSAFE_DRIVING" if bad else "NONE"
    sev = "HIGH" if bad else "INFO"
    throttle = clamp(speed * 0.75 + random.gauss(5, 8), 0, 100)
    brake = random.uniform(65, 120) if ev == "HARSH_BRAKING" else random.uniform(0, 18)
    tyres = [round(clamp(random.gauss(32, 1.8), 24, 38), 1) for _ in range(4)]
    return common(v) + [
        v.reg_number,
        v.city,
        v.driver_id,
        round(v.lat, 6),
        round(v.lon, 6),
        round(speed, 1),
        round(v.heading, 1),
        round(v.altitude, 1),
        round(v.odometer, 2),
        round(random.uniform(10, 95), 1),
        round(v.engine_temp, 1),
        round(v.soc, 1),
        round(v.voltage, 1),
        v.rpm,
        round(throttle, 1),
        round(brake, 1),
        *tyres,
        v.trip_id,
        v.ignition,
        ev,
        sev,
        int(bad),
        threat,
        v.firmware,
    ]


def gen_v2x(v, p):
    return gen_telematics(v, p)


def gen_gps(v, p):
    evolve(v)
    bad = anomaly(p)
    lat, lon = v.lat, v.lon
    jump = 0
    if bad:
        jump = random.uniform(5, 80)
        lat += random.uniform(0.1, 1)
        lon += random.uniform(0.1, 1)
    return common(v) + [
        round(lat, 6),
        round(lon, 6),
        round(v.altitude, 1),
        round(v.speed, 1),
        round(v.heading, 1),
        round(random.uniform(0.5, 5 if bad else 2), 2),
        round(random.uniform(0.5, 4), 2),
        random.randint(2 if bad else 7, 18),
        random.choice(["NO_FIX", "2D"] if bad else ["3D", "DGPS"]),
        f"GEO-{random.randint(1,20)}",
        random.choice(["DEPOT", "CITY", "HIGHWAY"]),
        random.choice(["ENTRY", "EXIT", "INSIDE"]),
        random.choice(["RESTRICTED", "OPERATIONAL"]),
        round(jump, 3),
        random.randint(-125, -55),
        int(bad),
        "GPS_SPOOFING" if bad else "NONE",
        "HIGH" if bad else "INFO",
    ]


def gen_battery(v, p):
    bad = anomaly(p)
    charging = v.ignition == "OFF" and chance(0.35)
    status = "CHARGING" if charging else "DISCHARGING"
    current = random.uniform(20, 130) * (1 if charging else -1)
    tmin = random.uniform(22, 38)
    tmax = tmin + random.uniform(0.5, 5)
    imbalance = random.uniform(5, 45)
    fault = "NONE"
    desc = "OK"
    threat = "NONE"
    sev = "INFO"
    if bad:
        tmax = random.uniform(58, 82)
        imbalance = random.uniform(100, 280)
        fault = random.choice(["P0A80", "P0A7F", "P1A10"])
        desc = "CELL_THERMAL_OR_IMBALANCE"
        threat = "BATTERY_ANOMALY"
        sev = "CRITICAL"
    v.soc = clamp(v.soc + (0.03 if charging else -0.01), 1, 100)
    return common(v) + [
        round(v.soc, 1),
        round(v.soh, 1),
        round(v.voltage, 1),
        round(current, 1),
        round(tmax, 1),
        round(tmin, 1),
        round(tmax - tmin, 2),
        round(v.voltage + random.uniform(-3, 3), 1),
        round(imbalance, 1),
        v.charge_cycles,
        status,
        round(random.uniform(20, 150) if charging else 0, 1),
        round(v.soc * 4.1, 1),
        fault,
        desc,
        round(random.uniform(0, 35), 1),
        round(random.uniform(0, 35), 2),
        int(bad),
        threat,
        sev,
    ]


def gen_canbus(v, p):
    v.can_counter += 1
    bad = anomaly(p)
    event = "NORMAL"
    err = "NONE"
    threat = "NONE"
    sev = "INFO"
    errflag = 0
    frame = random.choice(["0x100", "0x1A6", "0x220", "0x2F1", "0x3D0"])
    payload = hexstr(16)
    if bad:
        event = random.choice(["REPLAY", "FUZZING", "BUS_FLOOD"])
        err = event
        threat = "CAN_INJECTION"
        sev = "HIGH"
        errflag = 1
    return common(v) + [
        random.choice(["CAN0", "CAN1", "CAN2"]),
        frame,
        random.choice(["DATA", "REMOTE", "DIAGNOSTIC"]),
        8,
        payload,
        round(random.uniform(0, 100), 2),
        random.choice(ECUS),
        random.choice(ECUS),
        random.randint(0, 7),
        round(random.uniform(85, 99) if bad else random.uniform(15, 70), 1),
        v.can_counter,
        int(bad),
        err,
        event,
        sev,
        errflag,
        threat,
    ]


def gen_network(v, p):
    bad = anomaly(p)
    proto = random.choice(["TCP", "UDP", "HTTPS", "MQTT"])
    src = private_ip()
    dst = public_ip()
    status = "ESTABLISHED"
    threat = "NONE"
    sev = "INFO"
    if bad:
        src = public_ip()
        status = random.choice(["BLOCKED", "RESET", "TIMEOUT"])
        threat = random.choice(["PORT_SCAN", "C2_TRAFFIC", "DATA_EXFILTRATION"])
        sev = "HIGH"
    return common(v) + [
        random.choice(["TCU_ETH", "WIFI", "LTE", "5G"]),
        src,
        dst,
        random.randint(1024, 65535),
        random.choice([443, 8883, 22, 8080]),
        proto,
        random.randint(100, 500000),
        random.randint(100, 500000),
        random.randint(1, 2000),
        random.randint(1, 2000),
        round(random.uniform(10, 350), 1),
        status,
        random.choice(["TLS1.2", "TLS1.3"]),
        random.choice(["AES_128_GCM", "AES_256_GCM"]),
        sha256_text(),
        random.randint(10, 500) if bad else random.randint(0, 5),
        random.randint(10, 100) if bad else random.randint(0, 3),
        int(bad),
        threat,
        sev,
    ]


def gen_auth(v, p):
    bad = anomaly(p)
    status = "FAILED" if bad or chance(0.12) else "SUCCESS"
    failures = (
        random.randint(6, 15)
        if bad
        else (random.randint(1, 3) if status == "FAILED" else 0)
    )
    lock = int(bad and failures >= 8)
    threat = "BRUTE_FORCE" if bad else "NONE"
    sev = "HIGH" if bad else ("LOW" if status == "FAILED" else "INFO")
    return common(v) + [
        rid("USR", 4),
        random.choice(["PIN", "PASSWORD", "BIOMETRIC", "REMOTE_API"]),
        random.choice(["MOBILE_APP", "WIFI", "LTE", "KEYFOB"]),
        status,
        "INVALID_CREDENTIAL" if status == "FAILED" else "NONE",
        rid("SID"),
        public_ip(),
        rid("DEV", 5),
        random.choice(list(CITIES)),
        failures,
        lock,
        random.choice(["L1", "L2", "ADMIN"]),
        int(not bad and chance(0.75)),
        int(bad),
        threat,
        sev,
    ]


def gen_ota(v, p):
    bad = anomaly(p)
    expected = sha256_text()
    actual = sha256_text() if bad else expected
    old = v.firmware
    new = fw()
    status = "FAILED" if bad else random.choice(["SUCCESS", "IN_PROGRESS"])
    return common(v) + [
        old,
        new,
        rid("PKG"),
        expected,
        actual,
        int(expected == actual),
        status,
        random.choice(["DOWNLOAD", "VERIFY", "INSTALL", "REBOOT"]),
        random.choice(ECUS),
        round(random.uniform(30, 1800), 1),
        random.randint(10, 900),
        random.randint(20, 1200),
        int(bad),
        public_ip(),
        random.choice(["TLS1.2", "TLS1.3"]),
        int(not bad),
        int(bad),
        "OTA_TAMPERING" if bad else "NONE",
        "CRITICAL" if bad else "INFO",
    ]


def gen_cloud(v, p):
    bad = anomaly(p)
    code = (
        random.choice([401, 403, 429, 500])
        if bad
        else random.choice([200, 200, 201, 204])
    )
    err = "NONE" if code < 400 else f"HTTP_{code}"
    return common(v) + [
        random.choice(
            ["vehicle-api", "telemetry-service", "ota-service", "identity-service"]
        ),
        random.choice(["/api/v1/telemetry", "/api/v1/vehicle/status", "/api/v1/ota"]),
        random.choice(["GET", "POST", "PUT"]),
        code,
        random.randint(800, 5000) if bad else random.randint(20, 700),
        random.choice(["TCU-Agent/3.2", "MobileApp/5.1"]),
        sha256_text()[:32],
        random.randint(100, 100000),
        err,
        "ABNORMAL_API_ACTIVITY" if bad else "NONE",
        random.choice(["ap-south-1", "centralindia"]),
        random.choice(["AWS", "AZURE"]),
        int(bad),
        "API_ABUSE" if bad else "NONE",
        "HIGH" if bad else "INFO",
    ]


def gen_ecu(v, p):
    bad = anomaly(p)
    auth = "FAILED" if bad else "SUCCESS"
    key = int(not bad)
    return common(v) + [
        rid("ECU", 3),
        random.choice(ECUS),
        random.choice(["DEFAULT", "EXTENDED", "PROGRAMMING"]),
        f"0x{random.randint(10,39):02X}",
        f"0x{random.randint(0,9):02X}",
        random.choice(["READ", "WRITE", "ROUTINE_CONTROL"]),
        rid("REQ", 4),
        random.choice(["USER", "SERVICE", "OEM"]),
        auth,
        rid("DIAG"),
        hexstr(8),
        key,
        "0x33" if bad else "0x00",
        random.randint(1, 1800),
        int(bad),
        "UNAUTHORIZED_DIAGNOSTIC" if bad else "NONE",
        "HIGH" if bad else "INFO",
    ]


def gen_dtc(v, p):
    bad = anomaly(p)
    now = ts()
    code = random.choice(["P0A80", "U0100", "C0035", "B1001", "P0562"])
    status = "ACTIVE" if bad or chance(0.3) else "STORED"
    return [
        now,
        epoch(),
        v.vehicle_id,
        v.vin,
        v.model,
        code,
        random.choice(["POWERTRAIN", "NETWORK", "CHASSIS", "BODY"]),
        random.choice(
            [
                "Battery degradation",
                "Communication lost",
                "Sensor fault",
                "Voltage abnormal",
            ]
        ),
        random.choice(ECUS),
        status,
        "ON" if status == "ACTIVE" else "OFF",
        round(v.speed, 1),
        v.rpm,
        round(v.engine_temp, 1),
        random.randint(5, 30) if bad else random.randint(1, 4),
        past_ts(random.randint(10, 10000)),
        now,
        "NONE" if status == "ACTIVE" else "TECHNICIAN",
        int(bad),
        "HIGH" if bad else random.choice(["INFO", "LOW", "MEDIUM"]),
    ]


def gen_ids(v, p):
    bad = anomaly(p)
    attack = (
        random.choice(
            ["FIRMWARE_MISMATCH", "CAN_REPLAY", "PORT_SCAN", "CREDENTIAL_ATTACK"]
        )
        if bad
        else "BENIGN_TRAFFIC"
    )
    sev = "HIGH" if bad else "INFO"
    conf = (
        round(random.uniform(0.82, 0.99), 2)
        if bad
        else round(random.uniform(0.1, 0.65), 2)
    )
    return common(v) + [
        f"IDS-{random.randint(1,8)}",
        f"SIG-{random.randint(1000,9999)}",
        attack,
        random.choice(["CAN", "ETH", "UDS", "MQTT"]),
        random.choice(ECUS),
        random.choice(ECUS),
        random.choice(["Reconnaissance", "Initial Access", "Impact"]),
        random.choice(["Remote", "Local", "Wireless"]),
        conf,
        "BLOCK" if bad else "ALLOW",
        int(bad),
        rid("ALT"),
        random.choice(["TA0001", "TA0006", "TA0040"]),
        random.choice(["T0812", "T0856", "T0869"]),
        sev,
        int(bad),
        attack if bad else "NONE",
        random.randint(1, 50),
    ]


GENERATORS: Dict[str, Callable] = {
    "telematics": gen_telematics,
    "v2x": gen_v2x,
    "gps": gen_gps,
    "battery": gen_battery,
    "canbus": gen_canbus,
    "network": gen_network,
    "auth": gen_auth,
    "ota": gen_ota,
    "cloud": gen_cloud,
    "ecu": gen_ecu,
    "dtc": gen_dtc,
    "ids": gen_ids,
}
DEFAULT_RATES = {
    "telematics": 5.0,
    "canbus": 5.0,
    "gps": 3.0,
    "battery": 2.0,
    "v2x": 2.0,
    "network": 2.0,
    "cloud": 2.0,
    "ecu": 1.0,
    "ids": 1.0,
    "auth": 1.0,
    "dtc": 0.5,
    "ota": 0.3,
}
SOURCETYPES = {k: f"tata:vsoc:{k}" for k in GENERATORS}
FIELDS = {
    "telematics": "timestamp epoch vehicle_id vin model reg_number city driver_id latitude longitude speed_kmh heading_deg altitude_m odometer_km fuel_level_pct engine_temp_c battery_soc_pct battery_voltage_v rpm throttle_pct brake_pressure_bar tyre_pressure_fl tyre_pressure_fr tyre_pressure_rl tyre_pressure_rr trip_id ignition_state event_type severity anomaly_flag threat_type fw_version",
    "v2x": "timestamp epoch vehicle_id vin model reg_number city driver_id latitude longitude speed_kmh heading_deg altitude_m odometer_km fuel_level_pct engine_temp_c battery_soc_pct battery_voltage_v rpm throttle_pct brake_pressure_bar tyre_pressure_fl tyre_pressure_fr tyre_pressure_rl tyre_pressure_rr trip_id ignition_state event_type severity anomaly_flag threat_type fw_version",
    "gps": "timestamp epoch vehicle_id vin model latitude longitude altitude_m speed_kmh heading hdop vdop satellites_used fix_type geofence_id geofence_name geofence_status zone_type jump_distance_km signal_strength_dbm anomaly_flag threat_type severity",
    "battery": "timestamp epoch vehicle_id vin model soc_pct soh_pct voltage_v current_a temp_cell_max_c temp_cell_min_c temp_delta_c pack_voltage_v cell_imbalance_mv charge_cycles charge_status charge_rate_kw estimated_range_km bms_fault_code bms_fault_desc regeneration_kw energy_consumed_kwh anomaly_flag threat_type severity",
    "canbus": "timestamp epoch vehicle_id vin model can_channel frame_id message_type data_length payload_hex signal_value ecu_source ecu_destination priority bus_load_pct frame_count anomaly_flag error_type event_type severity error_flag threat_type",
    "network": "timestamp epoch vehicle_id vin model interface src_ip dst_ip src_port dst_port protocol bytes_sent bytes_recv packets_sent packets_recv latency_ms connection_status tls_version cipher_suite cert_fingerprint dropped_packets retransmissions anomaly_flag threat_type severity",
    "auth": "timestamp epoch vehicle_id vin model user_id auth_method channel auth_status failure_reason session_id ip_address device_id location_city consecutive_failures lockout_triggered privilege_level mfa_used anomaly_flag threat_type severity",
    "ota": "timestamp epoch vehicle_id vin model fw_version_old fw_version_new package_id package_hash_expected package_hash_actual hash_match update_status update_stage ecu_target download_size_mb download_duration_sec install_duration_sec rollback_triggered server_ip tls_version cert_valid anomaly_flag threat_type severity",
    "cloud": "timestamp epoch vehicle_id vin model service_name api_endpoint http_method response_code response_time_ms user_agent session_token_hash data_payload_bytes error_code error_message region cloud_provider anomaly_flag threat_type severity",
    "ecu": "timestamp epoch vehicle_id vin model ecu_id ecu_type session_type service_id sub_function request_type requester_id access_level auth_status diag_session_id security_seed key_match response_code session_duration_sec anomaly_flag threat_type severity",
    "dtc": "last_seen epoch vehicle_id vin model dtc_code dtc_type dtc_description ecu_reporting status mil_status freeze_frame_speed freeze_frame_rpm freeze_frame_temp occurrence_count first_seen timestamp cleared_by anomaly_flag severity",
    "ids": "timestamp epoch vehicle_id vin model ids_sensor_id signature_id signature_name protocol source_id dest_id attack_category attack_vector confidence_score action_taken anomaly_flag alert_id mitre_tactic mitre_technique severity blocked threat_type event_count",
}
FIELDS = {k: v.split() for k, v in FIELDS.items()}


@dataclass
class Stream:
    name: str
    rate: float
    handle: Optional[TextIO] = None
    rotate_at: float = 0
    count: int = 0


def open_stream(s, out, rotate):
    if s.handle:
        s.handle.close()
    d = out / f"tata_vsoc_{s.name}"
    d.mkdir(parents=True, exist_ok=True)
    s.handle = (
        d / f"tata_vsoc_{s.name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
    ).open("a", buffering=1, encoding="utf-8", newline="")
    s.rotate_at = time.time() + rotate


def parse_rates(items):
    rates = dict(DEFAULT_RATES)
    for item in items:
        name, val = item.split("=", 1)
        if name not in rates or float(val) < 0:
            raise ValueError(f"Invalid rate: {item}")
        rates[name] = float(val)
    return rates


def args():
    p = argparse.ArgumentParser(
        description="Continuous randomized VSOC generator for 12 Splunk sourcetypes"
    )
    p.add_argument("--output-dir", default="/opt/vsoc-demo/output")
    p.add_argument("--fleet-size", type=int, default=50)
    p.add_argument("--anomaly-percent", type=float, default=7.0)
    p.add_argument("--rotate-minutes", type=int, default=30)
    p.add_argument("--duration-seconds", type=int, default=0)
    p.add_argument("--rate", action="append", default=[], metavar="NAME=EPS")
    p.add_argument("--seed", type=int)
    p.add_argument("--no-stdout", action="store_true")
    p.add_argument("--print-splunk-config", action="store_true")
    return p.parse_args()


def print_config(out):
    print("# inputs.conf")
    for name in GENERATORS:
        print(
            f"\n[monitor://{(out/f'tata_vsoc_{name}'/'*.log').as_posix()}]\ndisabled = false\nindex = vsoc_demo\nsourcetype = {SOURCETYPES[name]}\ncrcSalt = <SOURCE>"
        )
    print(
        "\n# props.conf / transforms.conf: retain your existing CSV field extractions."
    )
    print(
        "# Timestamp settings for every tata:vsoc:* stanza:\n# SHOULD_LINEMERGE=false\n# TIME_PREFIX=^\n# TIME_FORMAT=%Y-%m-%d %H:%M:%S.%3N\n# TZ=UTC\n# MAX_TIMESTAMP_LOOKAHEAD=23"
    )
    print("\n# Expected field order:")
    for n in GENERATORS:
        print(f"# {SOURCETYPES[n]}: {','.join(FIELDS[n])}")


def splunk_file_main():
    a = args()
    if a.seed is not None:
        random.seed(a.seed)
    if (
        a.fleet_size < 1
        or not 0 <= a.anomaly_percent <= 100
        or a.rotate_minutes < 1
        or a.duration_seconds < 0
    ):
        return print("Invalid arguments", file=sys.stderr) or 2
    try:
        rates = parse_rates(a.rate)
    except ValueError as e:
        return print(e, file=sys.stderr) or 2
    out = Path(a.output_dir)
    if a.print_splunk_config:
        print_config(out)
        return 0
    out.mkdir(parents=True, exist_ok=True)
    fleet = build_fleet(a.fleet_size)
    streams = {n: Stream(n, r) for n, r in rates.items()}
    rotate = a.rotate_minutes * 60
    for s in streams.values():
        open_stream(s, out, rotate)
    print(
        f"Started 12 sourcetypes; fleet={len(fleet)}; total target EPS={sum(rates.values()):.1f}; anomaly={a.anomaly_percent}%"
    )
    start = last = time.monotonic()
    credits = {n: 0.0 for n in streams}
    try:
        while RUNNING and (
            not a.duration_seconds or time.monotonic() - start < a.duration_seconds
        ):
            now = time.monotonic()
            elapsed = now - last
            last = now
            for n, s in streams.items():
                credits[n] += s.rate * elapsed
                emit = int(credits[n])
                credits[n] -= emit
                for _ in range(emit):
                    if time.time() >= s.rotate_at:
                        open_stream(s, out, rotate)
                    v = random.choice(fleet)
                    values = GENERATORS[n](v, a.anomaly_percent)
                    if len(values) != len(FIELDS[n]):
                        raise RuntimeError(
                            f"{n}: generated {len(values)} fields, expected {len(FIELDS[n])}"
                        )
                    line = csvline(values)
                    s.handle.write(line + "\n")
                    s.count += 1
                    if not a.no_stdout:
                        print(f"[{SOURCETYPES[n]}] {line}")
            time.sleep(0.05)
    finally:
        for s in streams.values():
            if s.handle:
                s.handle.close()
        print(
            f"Stopped after {time.monotonic()-start:.1f}s; total={sum(s.count for s in streams.values())}"
        )
        for n, s in streams.items():
            print(f"  {SOURCETYPES[n]}: {s.count}")
    return 0


# ---------------- Microsoft Sentinel direct ingestion extension ----------------
import json, logging, os, urllib.parse, urllib.request, urllib.error, uuid

LOG = logging.getLogger("vsoc_sentinel_generator")
TABLE_SUFFIX = {
    "auth": "Auth",
    "battery": "Battery",
    "canbus": "CAN",
    "cloud": "Cloud",
    "dtc": "DTC",
    "ecu": "ECU",
    "gps": "GPS",
    "ids": "IDS",
    "network": "Network",
    "ota": "OTA",
    "telematics": "Telematics",
    "v2x": "V2X",
}
STREAMS = {k: f"Custom-VSOC{v}" for k, v in TABLE_SUFFIX.items()}
TYPE_HINTS = {
    "epoch": "long",
    "anomaly_flag": "boolean",
    "blocked": "boolean",
    "error_flag": "boolean",
    "hash_match": "boolean",
    "cert_valid": "boolean",
    "rollback_triggered": "boolean",
    "lockout_triggered": "boolean",
    "mfa_used": "boolean",
    "key_match": "boolean",
    "response_code": "string",
    "src_port": "long",
    "dst_port": "long",
    "bytes_sent": "long",
    "bytes_recv": "long",
    "packets_sent": "long",
    "packets_recv": "long",
    "dropped_packets": "long",
    "retransmissions": "long",
    "data_payload_bytes": "long",
    "response_time_ms": "long",
    "consecutive_failures": "long",
    "occurrence_count": "long",
    "frame_count": "long",
    "data_length": "long",
    "priority": "long",
    "satellites_used": "long",
    "charge_cycles": "long",
    "estimated_range_km": "long",
    "download_duration_sec": "long",
    "install_duration_sec": "long",
    "session_duration_sec": "long",
    "event_count": "long",
    "rpm": "long",
    "odometer_km": "long",
    "latitude": "real",
    "longitude": "real",
    "altitude_m": "real",
    "speed_kmh": "real",
    "heading": "real",
    "heading_deg": "real",
    "hdop": "real",
    "vdop": "real",
    "jump_distance_km": "real",
    "signal_strength_dbm": "real",
    "soc_pct": "real",
    "soh_pct": "real",
    "voltage_v": "real",
    "current_a": "real",
    "temp_cell_max_c": "real",
    "temp_cell_min_c": "real",
    "temp_delta_c": "real",
    "pack_voltage_v": "real",
    "cell_imbalance_mv": "real",
    "charge_rate_kw": "real",
    "regeneration_kw": "real",
    "energy_consumed_kwh": "real",
    "battery_soc_pct": "real",
    "battery_voltage_v": "real",
    "brake_pressure_bar": "real",
    "fuel_level_pct": "real",
    "engine_temp_c": "real",
    "throttle_pct": "real",
    "tyre_pressure_fl": "real",
    "tyre_pressure_fr": "real",
    "tyre_pressure_rl": "real",
    "tyre_pressure_rr": "real",
    "bus_load_pct": "real",
    "signal_value": "real",
    "latency_ms": "real",
    "download_size_mb": "real",
    "confidence_score": "real",
    "freeze_frame_speed": "real",
    "freeze_frame_temp": "real",
}


def field_type(name):
    return TYPE_HINTS.get(name, "string")


def to_pascal(name):
    return "".join(x[:1].upper() + x[1:] for x in name.split("_"))


def load_env_file(path):
    p = Path(path)
    if not p.is_file():
        raise RuntimeError(f"Environment file not found: {p}")
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def required_env(name):
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required setting: {name}")
    return value


def acquire_token(tenant, client, secret):
    url = f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
    data = urllib.parse.urlencode(
        {
            "grant_type": "client_credentials",
            "client_id": client,
            "client_secret": secret,
            "scope": "https://monitor.azure.com//.default",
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
            f"Azure token request failed HTTP {exc.code}: {exc.read().decode(errors='replace')[:2000]}"
        ) from exc
    return (
        result["access_token"],
        time.time() + int(result.get("expires_in", 3600)) - 300,
    )


def upload_batch(records, endpoint, dcr, stream, token, retries=5):
    url = f"{endpoint.rstrip('/')}/dataCollectionRules/{urllib.parse.quote(dcr,safe='')}/streams/{urllib.parse.quote(stream,safe='')}?api-version=2023-01-01"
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
            with urllib.request.urlopen(req, timeout=120) as response:
                return response.status
        except urllib.error.HTTPError as exc:
            body = exc.read().decode(errors="replace")
            if exc.code not in (408, 429, 500, 502, 503, 504) or attempt == retries - 1:
                raise RuntimeError(
                    f"Logs Ingestion API HTTP {exc.code}: {body[:3000]}"
                ) from exc
        except urllib.error.URLError:
            if attempt == retries - 1:
                raise
        time.sleep(min(2**attempt, 30) + random.random())


def convert_value(value, kind):
    if value is None or value == "":
        return None
    if kind == "boolean":
        return (
            bool(value)
            if isinstance(value, bool)
            else str(value).lower() in ("1", "true", "yes")
        )
    if kind == "long":
        return int(float(value))
    if kind == "real":
        return float(value)
    return str(value)


def event_record(dataset, vehicle, values, batch_id):
    fields = FIELDS[dataset]
    raw = {k: v for k, v in zip(fields, values)}
    first = values[0]
    event_time = first if "T" in str(first) else str(first).replace(" ", "T") + "Z"
    criticality = {
        "ADAS_ECU": "Critical",
        "BMS": "Critical",
        "POWERTRAIN_ECU": "Critical",
        "GATEWAY": "High",
        "TCU": "High",
        "BCM": "Medium",
        "CLUSTER_ECU": "Medium",
    }
    severity = str(raw.get("severity", "INFO")).upper()
    weights = {"INFO": 5, "LOW": 20, "MEDIUM": 45, "HIGH": 70, "CRITICAL": 95}
    anomaly = bool(raw.get("anomaly_flag", 0))
    risk = min(100, weights.get(severity, 10) + (5 if anomaly else 0))
    rec = {
        "TimeGenerated": event_time,
        "Brand": vehicle.brand,
        "Dataset": TABLE_SUFFIX[dataset],
        "GeneratorBatchId": batch_id,
        "RiskScore": risk,
        "AssetCriticality": criticality.get(
            str(
                raw.get("ecu_type")
                or raw.get("ecu_source")
                or raw.get("ecu_reporting")
                or ""
            ),
            "Medium",
        ),
        "CoverageStatus": "Simulated",
        "RawData": raw,
    }
    for name, value in raw.items():
        if name in ("timestamp", "last_seen"):
            continue
        rec[to_pascal(name)] = convert_value(value, field_type(name))
    return rec


def inventory_records(fleet, batch_id):
    now = (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )
    return [
        {
            "TimeGenerated": now,
            "Brand": v.brand,
            "Dataset": "VehicleInventory",
            "GeneratorBatchId": batch_id,
            "VehicleId": v.vehicle_id,
            "Vin": v.vin,
            "Model": v.model,
            "RegistrationNumber": v.reg_number,
            "City": v.city,
            "DriverId": v.driver_id,
            "FirmwareVersion": v.firmware,
            "VehicleCriticality": "High" if v.model.endswith("_EV") else "Medium",
            "OperationalStatus": "Active",
            "RawData": {"latitude": v.lat, "longitude": v.lon},
        }
        for v in fleet
    ]


def sentinel_args():
    p = argparse.ArgumentParser(
        description="Continuous multi-domain VSOC generator for Microsoft Sentinel"
    )
    p.add_argument(
        "--output-mode",
        choices=["sentinel", "file", "both", "stdout"],
        default="sentinel",
    )
    p.add_argument("--env-file", default="/etc/vsoc-live.env")
    p.add_argument("--output-dir", default="/home/sentinel/vsoc-live-output")
    p.add_argument("--fleet-size", type=int, default=100)
    p.add_argument("--anomaly-percent", type=float, default=7.0)
    p.add_argument("--duration-seconds", type=int, default=0)
    p.add_argument("--example-count", type=int, default=0)
    p.add_argument("--rate", action="append", default=[], metavar="NAME=EPS")
    p.add_argument("--batch-size", type=int, default=100)
    p.add_argument("--flush-seconds", type=int, default=10)
    p.add_argument("--seed", type=int)
    p.add_argument("--no-inventory", action="store_true")
    return p.parse_args()


def main():
    global RUNNING
    a = sentinel_args()
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    if a.seed is not None:
        random.seed(a.seed)
    if a.fleet_size < 1 or not 0 <= a.anomaly_percent <= 100 or a.batch_size < 1:
        raise RuntimeError("Invalid fleet, anomaly or batch setting")
    rates = parse_rates(a.rate)
    fleet = build_fleet(a.fleet_size)
    batch_id = str(uuid.uuid4())
    use_sentinel = a.output_mode in ("sentinel", "both")
    use_file = a.output_mode in ("file", "both")
    endpoint = dcr = tenant = client = secret = None
    access = None
    expiry = 0
    if use_sentinel:
        load_env_file(a.env_file)
        tenant = required_env("AZURE_TENANT_ID")
        client = required_env("AZURE_CLIENT_ID")
        secret = required_env("AZURE_CLIENT_SECRET")
        endpoint = required_env("LOGS_INGESTION_ENDPOINT")
        dcr = required_env("DCR_IMMUTABLE_ID")
        access, expiry = acquire_token(tenant, client, secret)
    handles = {}
    buffers = {k: [] for k in GENERATORS}
    last_flush = {k: time.monotonic() for k in GENERATORS}
    out = Path(a.output_dir)
    if use_file:
        out.mkdir(parents=True, exist_ok=True)
        for k in GENERATORS:
            handles[k] = (out / f"vsoc_{k}.jsonl").open(
                "a", encoding="utf-8", buffering=1
            )

    def flush(k):
        nonlocal access, expiry
        if not buffers[k] or not use_sentinel:
            return
        if time.time() >= expiry:
            access, expiry = acquire_token(tenant, client, secret)
        sending = list(buffers[k])
        status = upload_batch(sending, endpoint, dcr, STREAMS[k], access)
        LOG.info("%s uploaded %s HTTP %s", k, len(sending), status)
        buffers[k].clear()
        last_flush[k] = time.monotonic()

    if use_sentinel and not a.no_inventory:
        inventory = inventory_records(fleet, batch_id)
        if time.time() >= expiry:
            access, expiry = acquire_token(tenant, client, secret)
        LOG.info(
            "inventory uploaded %s HTTP %s",
            len(inventory),
            upload_batch(
                inventory, endpoint, dcr, "Custom-VSOCVehicleInventory", access
            ),
        )
    start = last = time.monotonic()
    credits = {k: 0.0 for k in GENERATORS}
    total = 0
    LOG.info(
        "Started Microsoft Sentinel generator; fleet=%s; target EPS=%.1f; anomaly=%.1f%%",
        len(fleet),
        sum(rates.values()),
        a.anomaly_percent,
    )
    try:
        while RUNNING and (
            not a.duration_seconds or time.monotonic() - start < a.duration_seconds
        ):
            if a.example_count and total >= a.example_count:
                break
            now = time.monotonic()
            elapsed = now - last
            last = now
            for k, gen in GENERATORS.items():
                credits[k] += rates[k] * elapsed
                emit = int(credits[k])
                credits[k] -= emit
                for _ in range(emit):
                    if a.example_count and total >= a.example_count:
                        break
                    v = random.choice(fleet)
                    values = gen(v, a.anomaly_percent)
                    if len(values) != len(FIELDS[k]):
                        raise RuntimeError(
                            f"{k}: generated {len(values)} fields, expected {len(FIELDS[k])}"
                        )
                    rec = event_record(k, v, values, batch_id)
                    total += 1
                    if use_file:
                        handles[k].write(json.dumps(rec, separators=(",", ":")) + "\n")
                    if a.output_mode == "stdout":
                        print(json.dumps(rec, separators=(",", ":")), flush=True)
                    if use_sentinel:
                        buffers[k].append(rec)
                    if use_sentinel and len(buffers[k]) >= a.batch_size:
                        flush(k)
                if (
                    use_sentinel
                    and buffers[k]
                    and time.monotonic() - last_flush[k] >= a.flush_seconds
                ):
                    flush(k)
            time.sleep(0.05)
    finally:
        for k in GENERATORS:
            try:
                flush(k)
            except Exception as exc:
                LOG.exception("Final %s upload failed: %s", k, exc)
        for h in handles.values():
            h.close()
        LOG.info("Stopped; generated=%s", total)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        LOG.exception("Generator failed: %s", exc)
        sys.exit(1)
