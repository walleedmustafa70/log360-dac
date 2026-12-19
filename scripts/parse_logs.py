import json
import re
import sys
from pathlib import Path

KV_RE = re.compile(r'(\w+)="([^"]*)"')


def parse_technitium(message: str) -> dict:
    fields = dict(KV_RE.findall(message))
    return {
        "source": "technitium",
        "client_ip": fields.get("clientIp"),
        "qname": fields.get("qName"),
        "qtype": fields.get("qType"),
        "rcode": fields.get("rCode"),
        "response_type": fields.get("responseType"),
    }


def parse_pfsense(message: str) -> dict:
    if message.startswith("["):
        sig_match = re.search(r"\[([^\]]+)\]\s+([^\[]+)", message)
        return {
            "source": "suricata",
            "sid": sig_match.group(1) if sig_match else None,
            "signature": sig_match.group(2).strip() if sig_match else message,
        }
    parts = message.split(",")
    if len(parts) >= 21 and parts[6].lower() in {"block", "pass"}:
        return {
            "source": "pfsense_filterlog",
            "action": parts[6].lower(),
            "interface": parts[4],
            "protocol": parts[16].lower(),
            "src_ip": parts[18],
            "dst_ip": parts[19],
        }
    return {"source": "pfsense_other", "raw": message}


def parse_cloudflare(message: str) -> dict:
    start = message.find("{")
    if start == -1:
        return {"source": "cloudflare", "raw": message}
    data = json.loads(message[start:])
    return {
        "source": "cloudflare",
        "client_ip": data.get("clientIP"),
        "country": data.get("clientCountryName"),
        "host": data.get("clientRequestHTTPHost"),
        "method": data.get("clientRequestHTTPMethodName"),
        "path": data.get("clientRequestPath"),
        "status": data.get("edgeResponseStatus"),
        "user_agent": data.get("userAgent"),
    }


def normalize_record(record: dict) -> dict:
    msg = record.get("Message") or record.get("message") or ""
    src = (record.get("Source") or record.get("source") or "").lower()
    if "technitium" in src or "responseType=" in msg:
        parsed = parse_technitium(msg)
    elif "cloudflare" in src or '"clientRequestHTTPHost"' in msg:
        parsed = parse_cloudflare(msg)
    else:
        parsed = parse_pfsense(msg)
    parsed["device"] = record.get("Device") or record.get("device")
    parsed["time"] = record.get("Time") or record.get("time")
    return parsed


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python3 scripts/parse_logs.py <path-to-jsonl>", file=sys.stderr)
        return 2
    path = Path(sys.argv[1])
    count = 0
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            normalized = normalize_record(json.loads(line))
            print(json.dumps(normalized))
            count += 1
    return 0 if count >= 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
