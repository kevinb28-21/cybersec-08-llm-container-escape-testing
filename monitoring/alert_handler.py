"""
monitoring/alert_handler.py
-----------------------------
Processes Falco alerts for LLM container deployments.
Receives JSON events from Falco's HTTP output, classifies severity,
logs to file, and (optionally) sends notifications.

Falco HTTP output config (/etc/falco/falco.yaml):
    json_output: true
    http_output:
      enabled: true
      url: http://alert-handler:5001/alert

Usage:
    python monitoring/alert_handler.py --port 5001 --log-file alerts.log
"""

import json
import logging
import argparse
from datetime import datetime
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler
from dataclasses import dataclass, asdict


@dataclass
class FalcoAlert:
    timestamp: str
    rule: str
    priority: str
    output: str
    output_fields: dict
    container_id: str
    container_name: str
    image: str
    hostname: str


PRIORITY_COLORS = {
    "CRITICAL": "\033[91m",  # red
    "HIGH":     "\033[93m",  # yellow
    "MEDIUM":   "\033[94m",  # blue
    "LOW":      "\033[92m",  # green
    "RESET":    "\033[0m",
}

# Rules that always require immediate attention
ESCALATE_RULES = {
    "LLM Container Accessing Docker Socket",
    "Kernel Module Load Attempt in Container",
    "Namespace Manipulation Attempt",
    "LLM Service Spawns Unexpected Shell",
}


def parse_falco_alert(raw: dict) -> FalcoAlert:
    output_fields = raw.get("output_fields", {})
    return FalcoAlert(
        timestamp=raw.get("time", datetime.utcnow().isoformat()),
        rule=raw.get("rule", "unknown"),
        priority=raw.get("priority", "UNKNOWN"),
        output=raw.get("output", ""),
        output_fields=output_fields,
        container_id=output_fields.get("container.id", "host"),
        container_name=output_fields.get("container.name", "unknown"),
        image=output_fields.get("container.image.repository", "unknown"),
        hostname=output_fields.get("hostname", "unknown"),
    )


def handle_alert(alert: FalcoAlert, logger: logging.Logger, escalate_fn=None):
    """Process a single Falco alert."""
    color = PRIORITY_COLORS.get(alert.priority, "")
    reset = PRIORITY_COLORS["RESET"]
    msg = (
        f"{color}[{alert.priority}]{reset} {alert.rule} | "
        f"container={alert.container_name} image={alert.image} | "
        f"{alert.output}"
    )
    if alert.priority == "CRITICAL":
        logger.critical(msg)
    elif alert.priority == "HIGH":
        logger.error(msg)
    elif alert.priority == "MEDIUM":
        logger.warning(msg)
    else:
        logger.info(msg)

    if alert.rule in ESCALATE_RULES and escalate_fn:
        escalate_fn(alert)


def escalate_alert(alert: FalcoAlert):
    """Placeholder for escalation integrations (PagerDuty, Slack, SIEM, etc.)."""
    print(f"\n🚨 ESCALATION TRIGGERED: {alert.rule}")
    print(f"   Container: {alert.container_name} ({alert.image})")
    print(f"   Output: {alert.output}")
    print(f"   Time: {alert.timestamp}")
    print(f"   Recommended action: Isolate container immediately.\n")
    # Integration point: POST to Slack/PagerDuty/SIEM here


class FalcoAlertHandler(BaseHTTPRequestHandler):
    """HTTP handler that receives Falco JSON alerts."""
    logger = None
    alert_log_path = None

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8")
        self.send_response(200)
        self.end_headers()
        try:
            raw = json.loads(body)
            alert = parse_falco_alert(raw)
            handle_alert(alert, self.logger, escalate_fn=escalate_alert)
            if self.alert_log_path:
                with open(self.alert_log_path, "a") as f:
                    f.write(json.dumps(asdict(alert)) + "\n")
        except Exception as e:
            self.logger.error(f"Failed to parse Falco alert: {e} | body={body[:200]}")

    def log_message(self, format, *args):
        pass  # Suppress default access log


def setup_logger(log_level: str = "INFO") -> logging.Logger:
    logger = logging.getLogger("falco_alert_handler")
    logger.setLevel(getattr(logging, log_level.upper(), logging.INFO))
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter(
        "%(asctime)s %(name)s %(levelname)s %(message)s", datefmt="%Y-%m-%dT%H:%M:%SZ"
    ))
    logger.addHandler(handler)
    return logger


def main():
    parser = argparse.ArgumentParser(description="Falco Alert Handler for LLM Containers")
    parser.add_argument("--port", type=int, default=5001)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--log-file", default="alerts/falco_alerts.jsonl")
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args()

    Path(args.log_file).parent.mkdir(parents=True, exist_ok=True)
    logger = setup_logger(args.log_level)

    FalcoAlertHandler.logger = logger
    FalcoAlertHandler.alert_log_path = args.log_file

    logger.info(f"Falco alert handler listening on {args.host}:{args.port}")
    logger.info(f"Logging alerts to {args.log_file}")

    server = HTTPServer((args.host, args.port), FalcoAlertHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        logger.info("Alert handler stopped.")


if __name__ == "__main__":
    main()
