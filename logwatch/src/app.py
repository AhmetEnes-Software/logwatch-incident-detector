from datetime import datetime
from collections import defaultdict, Counter, deque
import math
import json
import os

def parse_line(line: str):
    parts = line.strip().split()
    if len(parts) < 6:
        return None

    ts_str = parts[0]
    service = parts[1]
    level = parts[2]
    method = parts[3]
    path = parts[4]
    status = parts[5]

    ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))

    extra = {}
    for p in parts[6:]:
        if "=" in p:
            k, v = p.split("=", 1)
            extra[k] = v

    return {
        "timestamp": ts,
        "service": service,
        "level": level,
        "method": method,
        "path": path,
        "status": status,
        "extra": extra
    }

def minute_bucket(ts: datetime):
    return ts.replace(second=0, microsecond=0)

def mean_std(values):
    n = len(values)
    if n == 0:
        return 0.0, 0.0
    mean = sum(values) / n
    if n < 2:
        return mean, 0.0
    var = sum((x - mean) ** 2 for x in values) / (n - 1)
    return mean, math.sqrt(var)

def add_one_minute(dt):
    if dt.minute < 59:
        return dt.replace(minute=dt.minute + 1)
    return dt.replace(hour=dt.hour + 1, minute=0)

def build_complete_minute_series(minute_counts: dict):
    if not minute_counts:
        return [], []
    minutes_sorted = sorted(minute_counts.keys())
    start = minutes_sorted[0]
    end = minutes_sorted[-1]

    minutes = []
    values = []
    cur = start
    while cur <= end:
        minutes.append(cur)
        values.append(minute_counts.get(cur, 0))
        cur = add_one_minute(cur)
    return minutes, values

def detect_anomalies(minutes, values, window=5, z_threshold=2.5, min_errors=2):
    alerts = []
    history = deque(maxlen=window)

    for minute, count in zip(minutes, values):
        if len(history) >= 3:
            mu, sigma = mean_std(list(history))
            if sigma > 0:
                z = (count - mu) / sigma
                is_anomaly = (count >= min_errors) and (z >= z_threshold)
            else:
                z = 0.0
                is_anomaly = (count >= min_errors) and (count >= mu + 2)

            if is_anomaly:
                alerts.append({
                    "minute": minute,
                    "count": count,
                    "baseline_mean": round(mu, 2),
                    "baseline_std": round(sigma, 2),
                    "z": round(z, 2),
                })
        history.append(count)

    return alerts

def apply_cooldown(alerts, cooldown_minutes=3):
    """
    Prevent alert spam: if two alerts are closer than cooldown_minutes,
    keep only the first one.
    """
    if not alerts:
        return []
    filtered = []
    last_minute = None
    for a in alerts:
        if last_minute is None:
            filtered.append(a)
            last_minute = a["minute"]
            continue
        delta = int((a["minute"] - last_minute).total_seconds() // 60)
        if delta >= cooldown_minutes:
            filtered.append(a)
            last_minute = a["minute"]
    return filtered

def main():
    log_path = "data/api.log"

    # per-minute error counts (global)
    errors_per_minute = defaultdict(int)

    # endpoint -> minute -> error count
    endpoint_errors_per_minute = defaultdict(lambda: defaultdict(int))

    # per-endpoint aggregated info (for incident summary)
    endpoint_error_types = defaultdict(Counter)   # endpoint -> Counter(error_type)
    endpoint_status_codes = defaultdict(Counter)  # endpoint -> Counter(status)
    endpoint_methods = defaultdict(Counter)       # endpoint -> Counter(method)

    # global counters
    errors_by_endpoint = Counter()
    errors_by_status = Counter()
    errors_by_type = Counter()

    # Read logs
    with open(log_path, "r", encoding="utf-8") as f:
        for line in f:
            event = parse_line(line)
            if event is None:
                continue

            if event["level"] == "ERROR":
                m = minute_bucket(event["timestamp"])
                ep = event["path"]

                errors_per_minute[m] += 1
                endpoint_errors_per_minute[ep][m] += 1

                # global counters
                errors_by_endpoint[ep] += 1
                errors_by_status[event["status"]] += 1
                err_type = event["extra"].get("error", "UnknownError")
                errors_by_type[err_type] += 1

                # per-endpoint summary
                endpoint_error_types[ep][err_type] += 1
                endpoint_status_codes[ep][event["status"]] += 1
                endpoint_methods[ep][event["method"]] += 1

    # Build continuous series
    minutes, values = build_complete_minute_series(errors_per_minute)

    print("=== ERROR COUNT PER MINUTE (GLOBAL) ===")
    for minute, count in zip(minutes, values):
        print(minute.isoformat(), "->", count)

    # Detect global anomalies
    global_alerts = detect_anomalies(minutes, values)
    global_alerts = apply_cooldown(global_alerts, cooldown_minutes=3)

    print("\n=== ALERTS (GLOBAL BASELINE) ===")
    if not global_alerts:
        print("No anomaly detected.")
    else:
        for a in global_alerts:
            print(
                f"ANOMALY: {a['minute'].isoformat()} "
                f"count={a['count']} baseline_mean={a['baseline_mean']} "
                f"baseline_std={a['baseline_std']} z={a['z']}"
            )

    # Endpoint anomalies + incident summaries
    print("\n=== ALERTS (ENDPOINT BASELINE) ===")
    incident_reports = []
    any_endpoint_alert = False

    for ep, per_min in endpoint_errors_per_minute.items():
        ep_minutes, ep_values = build_complete_minute_series(per_min)
        ep_alerts = detect_anomalies(ep_minutes, ep_values)
        ep_alerts = apply_cooldown(ep_alerts, cooldown_minutes=3)

        for a in ep_alerts:
            any_endpoint_alert = True

            top_err = endpoint_error_types[ep].most_common(1)[0] if endpoint_error_types[ep] else ("UnknownError", 0)
            top_status = endpoint_status_codes[ep].most_common(1)[0] if endpoint_status_codes[ep] else ("?", 0)
            top_method = endpoint_methods[ep].most_common(1)[0] if endpoint_methods[ep] else ("?", 0)

            summary = {
                "type": "endpoint_anomaly",
                "endpoint": ep,
                "minute": a["minute"].isoformat(),
                "error_count": a["count"],
                "baseline_mean": a["baseline_mean"],
                "baseline_std": a["baseline_std"],
                "z": a["z"],
                "top_method": top_method[0],
                "top_status": top_status[0],
                "top_error_type": top_err[0],
            }
            incident_reports.append(summary)

            print(
                f"INCIDENT: endpoint={ep} minute={a['minute'].isoformat()} "
                f"errors={a['count']} z={a['z']} "
                f"top_error={top_err[0]} top_status={top_status[0]} top_method={top_method[0]}"
            )

    if not any_endpoint_alert:
        print("No endpoint anomaly detected.")

    print("\n=== TOP ERROR SOURCES ===")
    if errors_by_endpoint:
        print("Endpoints:", errors_by_endpoint.most_common(3))
    if errors_by_status:
        print("Status codes:", errors_by_status.most_common(3))
    if errors_by_type:
        print("Error types:", errors_by_type.most_common(3))

    # Save JSON report (GitHub-friendly)
    os.makedirs("outputs", exist_ok=True)
    out = {
        "source": log_path,
        "global_alerts": [
            {**a, "minute": a["minute"].isoformat()} for a in global_alerts
        ],
        "endpoint_incidents": incident_reports,
        "top_sources": {
            "endpoints": errors_by_endpoint.most_common(5),
            "status_codes": errors_by_status.most_common(5),
            "error_types": errors_by_type.most_common(5),
        },
    }
    with open("outputs/report.json", "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=2)

    print("\nSaved -> outputs/report.json")

if __name__ == "__main__":
    main()
