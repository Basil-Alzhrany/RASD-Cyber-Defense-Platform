from flask import Flask, render_template, jsonify
import subprocess
import json

app = Flask(__name__)

from rasd_api import rasd
app.register_blueprint(rasd)

def get_alerts():
    containers = subprocess.check_output(
        ["docker", "ps", "-q", "--filter", "name=enterprise-ids"],
        text=True, timeout=5
    ).split()

    if len(containers) != 1:
        raise RuntimeError("IDS unavailable")

    output = subprocess.check_output(
        ["docker", "exec", containers[0],
         "tail", "-n", "2000", "/var/log/suricata/eve.json"],
        text=True, timeout=10
    )

    alerts = []

    for line in output.splitlines():
        try:
            event = json.loads(line)
            if event.get("event_type") == "alert":
                alert = event.get("alert", {})
                alerts.append({
                    "time": event.get("timestamp"),
                    "source": event.get("src_ip"),
                    "destination": event.get("dest_ip"),
                    "protocol": event.get("proto"),
                    "signature": alert.get("signature"),
                    "severity": alert.get("severity"),
                    "action": alert.get("action")
                })
        except json.JSONDecodeError:
            continue

    return alerts[::-1]

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/api/alerts")
def alerts_api():
    try:
        alerts = get_alerts()
        return jsonify({
            "status": "connected",
            "total": len(alerts),
            "alerts": alerts
        })
    except (subprocess.SubprocessError, OSError, RuntimeError):
        return jsonify({
            "status": "unavailable",
            "alerts": []
        }), 503


@app.route("/rasd")
def rasd_dashboard():
    return render_template("rasd.html")

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
