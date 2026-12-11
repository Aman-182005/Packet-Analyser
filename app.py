import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import uuid
from typing import Any, Dict, List

from flask import Flask, jsonify, render_template, request, send_file

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BUILD_DIR = os.path.join(BASE_DIR, "build")
WEB_RUNS_DIR = os.path.join(BASE_DIR, "web_runs")
SAMPLE_PCAP = os.path.join(BASE_DIR, "test_dpi.pcap")
GENERATE_SCRIPT = os.path.join(BASE_DIR, "generate_test_pcap.py")

DPI_ENGINE_BIN = os.path.join(BUILD_DIR, "dpi_engine.exe" if os.name == "nt" else "dpi_engine")
PACKET_ANALYZER_BIN = os.path.join(BUILD_DIR, "packet_analyzer.exe" if os.name == "nt" else "packet_analyzer")

SUPPORTED_APPS = [
    "YouTube",
    "Facebook",
    "Instagram",
    "Twitter/X",
    "TikTok",
    "Netflix",
    "Google",
    "Amazon",
    "Microsoft",
    "Apple",
    "WhatsApp",
    "Telegram",
    "Spotify",
    "Zoom",
    "Discord",
    "GitHub",
    "Cloudflare",
    "HTTP",
    "HTTPS",
    "DNS",
]

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024 * 1024  # 64 MB max PCAP upload


def parse_list_field(raw_value: Any) -> List[str]:
    if not raw_value:
        return []
    if isinstance(raw_value, list):
        return [str(x).strip() for x in raw_value if str(x).strip()]
    text = str(raw_value).strip()
    if text.startswith("["):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, list):
                return [str(x).strip() for x in parsed if str(x).strip()]
        except ValueError:
            pass
    return [item.strip() for item in re.split(r"[,;\n]+", text) if item.strip()]


def parse_packet_inspector_output(stdout_text: str) -> List[Dict[str, Any]]:
    """Parse structured packet blocks emitted by packet_analyzer."""
    packets: List[Dict[str, Any]] = []
    blocks = re.split(r"========== Packet #(\d+) ==========", stdout_text)
    # blocks[0] is header, then pairs (packet_num, body)
    for idx in range(1, len(blocks) - 1, 2):
        pkt_num = int(blocks[idx])
        body = blocks[idx + 1]
        pkt: Dict[str, Any] = {
            "num": pkt_num,
            "time": "",
            "src_mac": "",
            "dst_mac": "",
            "ether_type": "",
            "src_ip": "",
            "dst_ip": "",
            "protocol": "",
            "ttl": "",
            "src_port": None,
            "dst_port": None,
            "flags": "",
            "payload_length": 0,
            "payload_preview": "",
        }
        for line in body.splitlines():
            s = line.strip()
            if s.startswith("Time:"):
                pkt["time"] = s.split("Time:", 1)[1].strip()
            elif s.startswith("Source MAC:"):
                pkt["src_mac"] = s.split(":", 1)[1].strip()
            elif s.startswith("Destination MAC:"):
                pkt["dst_mac"] = s.split(":", 1)[1].strip()
            elif s.startswith("EtherType:"):
                pkt["ether_type"] = s.split(":", 1)[1].strip()
            elif s.startswith("Source IP:"):
                pkt["src_ip"] = s.split(":", 1)[1].strip()
            elif s.startswith("Destination IP:"):
                pkt["dst_ip"] = s.split(":", 1)[1].strip()
            elif s.startswith("Protocol:"):
                pkt["protocol"] = s.split(":", 1)[1].strip()
            elif s.startswith("TTL:"):
                pkt["ttl"] = s.split(":", 1)[1].strip()
            elif s.startswith("Source Port:"):
                try:
                    pkt["src_port"] = int(s.split(":", 1)[1].strip())
                except ValueError:
                    pass
            elif s.startswith("Destination Port:"):
                try:
                    pkt["dst_port"] = int(s.split(":", 1)[1].strip())
                except ValueError:
                    pass
            elif s.startswith("Flags:"):
                pkt["flags"] = s.split(":", 1)[1].strip()
            elif s.startswith("Length:"):
                m = re.search(r"(\d+)", s)
                if m:
                    pkt["payload_length"] = int(m.group(1))
            elif s.startswith("Preview:"):
                pkt["payload_preview"] = s.split("Preview:", 1)[1].strip()
        packets.append(pkt)
    return packets


def prune_old_runs(max_keep: int = 15) -> None:
    if not os.path.isdir(WEB_RUNS_DIR):
        return
    entries = []
    for name in os.listdir(WEB_RUNS_DIR):
        full = os.path.join(WEB_RUNS_DIR, name)
        if os.path.isdir(full):
            entries.append((os.path.getmtime(full), full))
    entries.sort(reverse=True)
    for _, old_dir in entries[max_keep:]:
        shutil.rmtree(old_dir, ignore_errors=True)


@app.route("/")
def index():
    return render_template("index.html", apps=SUPPORTED_APPS)


@app.route("/api/status", methods=["GET"])
def api_status():
    ready = os.path.isfile(DPI_ENGINE_BIN)
    return jsonify({
        "dpi_engine_ready": ready,
        "packet_analyzer_ready": os.path.isfile(PACKET_ANALYZER_BIN),
        "sample_pcap_ready": os.path.isfile(SAMPLE_PCAP),
        "sample_pcap_size": os.path.getsize(SAMPLE_PCAP) if os.path.isfile(SAMPLE_PCAP) else 0,
        "supported_apps": SUPPORTED_APPS,
        "build_hint": "" if ready else "Run 'cmake -B build && cmake --build build' to compile native binaries for this OS.",
    })


@app.route("/api/generate-test-pcap", methods=["POST"])
def api_generate_test_pcap():
    if not os.path.isfile(GENERATE_SCRIPT):
        return jsonify({"error": "generate_test_pcap.py not found"}), 404
    try:
        proc = subprocess.run(
            [sys.executable, GENERATE_SCRIPT],
            cwd=BASE_DIR,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except subprocess.TimeoutExpired:
        return jsonify({"error": "Generating test_dpi.pcap timed out."}), 504
    if proc.returncode != 0:
        return jsonify({"error": proc.stderr or proc.stdout or "Failed to generate test_dpi.pcap"}), 500
    return jsonify({
        "ok": True,
        "message": proc.stdout.strip(),
        "size": os.path.getsize(SAMPLE_PCAP) if os.path.isfile(SAMPLE_PCAP) else 0,
    })


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    if not os.path.isfile(DPI_ENGINE_BIN):
        return jsonify({"error": f"DPI engine binary not found at {DPI_ENGINE_BIN}. Build the C++ project first."}), 500

    os.makedirs(WEB_RUNS_DIR, exist_ok=True)
    prune_old_runs()

    run_id = uuid.uuid4().hex[:12]
    run_dir = os.path.join(WEB_RUNS_DIR, run_id)
    os.makedirs(run_dir, exist_ok=True)

    pcap_source = request.form.get("pcap_source", "sample")
    input_filename = "test_dpi.pcap"

    if pcap_source == "upload":
        uploaded = request.files.get("pcap_file")
        if not uploaded or not uploaded.filename:
            return jsonify({"error": "Please select a .pcap file to upload."}), 400
        safe_name = os.path.basename(uploaded.filename)
        if not safe_name.lower().endswith(".pcap"):
            return jsonify({"error": "Only standard .pcap files are supported (convert .pcapng to .pcap in Wireshark)."}), 400
        input_path = os.path.join(run_dir, "input.pcap")
        uploaded.save(input_path)
        input_filename = safe_name
    else:
        if not os.path.isfile(SAMPLE_PCAP):
            return jsonify({"error": "Sample test_dpi.pcap not found. Click 'Generate Sample PCAP' first."}), 404
        input_path = SAMPLE_PCAP

    output_path = os.path.join(run_dir, "filtered.pcap")
    json_path = os.path.join(run_dir, "report.json")

    block_ips = parse_list_field(request.form.get("block_ips"))
    block_apps = parse_list_field(request.form.get("block_apps"))
    block_domains = parse_list_field(request.form.get("block_domains"))
    block_ports = parse_list_field(request.form.get("block_ports"))

    # Strict validation for user-supplied IPs and ports
    validated_ips: List[str] = []
    for ip in block_ips:
        try:
            validated_ips.append(str(ipaddress.IPv4Address(ip)))
        except ipaddress.AddressValueError:
            return jsonify({"error": f"Invalid IPv4 address: '{ip}'. Expected dotted quad (e.g. 192.168.1.50)."}), 400

    validated_ports: List[str] = []
    for port in block_ports:
        if not port.isdigit() or not (1 <= int(port) <= 65535):
            return jsonify({"error": f"Invalid TCP/UDP port: '{port}'. Must be between 1 and 65535."}), 400
        validated_ports.append(str(int(port)))

    try:
        lbs = max(1, min(8, int(request.form.get("lbs", 2))))
    except ValueError:
        lbs = 2
    try:
        fps = max(1, min(8, int(request.form.get("fps", 2))))
    except ValueError:
        fps = 2

    cmd = [DPI_ENGINE_BIN, input_path, output_path, "--lbs", str(lbs), "--fps", str(fps), "--json", json_path]
    for ip in validated_ips:
        cmd.extend(["--block-ip", ip])
    for app_name in block_apps:
        cmd.extend(["--block-app", app_name])
    for dom in block_domains:
        cmd.extend(["--block-domain", dom])
    for port in validated_ports:
        cmd.extend(["--block-port", port])

    try:
        proc = subprocess.run(cmd, cwd=BASE_DIR, capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return jsonify({"error": "DPI Engine timed out while analyzing the PCAP file."}), 504

    if proc.returncode != 0:
        return jsonify({
            "error": "DPI Engine failed to process the capture.",
            "stdout": proc.stdout,
            "stderr": proc.stderr,
        }), 500

    if not os.path.isfile(json_path):
        return jsonify({"error": "JSON report was not generated.", "stdout": proc.stdout}), 500

    with open(json_path, "r", encoding="utf-8") as jf:
        report_data = json.load(jf)

    packets: List[Dict[str, Any]] = []
    if os.path.isfile(PACKET_ANALYZER_BIN):
        try:
            pa_proc = subprocess.run(
                [PACKET_ANALYZER_BIN, input_path, "250"],
                cwd=BASE_DIR,
                capture_output=True,
                text=True,
                timeout=30,
            )
            if pa_proc.returncode == 0:
                packets = parse_packet_inspector_output(pa_proc.stdout)
        except subprocess.TimeoutExpired:
            pass

    display_cmd = [os.path.basename(DPI_ENGINE_BIN), input_filename, "filtered.pcap", "--lbs", str(lbs), "--fps", str(fps)]
    for ip in validated_ips:
        display_cmd.extend(["--block-ip", ip])
    for app_name in block_apps:
        display_cmd.extend(["--block-app", app_name])
    for dom in block_domains:
        display_cmd.extend(["--block-domain", dom])
    for port in validated_ports:
        display_cmd.extend(["--block-port", port])

    return jsonify({
        "run_id": run_id,
        "input_filename": input_filename,
        "command": " ".join(display_cmd),
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "report": report_data,
        "packets": packets,
        "download_url": f"/api/download/{run_id}",
    })


@app.route("/api/download/<run_id>", methods=["GET"])
def api_download(run_id: str):
    if not re.fullmatch(r"[0-9a-f]{12}", run_id):
        return jsonify({"error": "Invalid run id"}), 400
    out_file = os.path.join(WEB_RUNS_DIR, run_id, "filtered.pcap")
    if not os.path.isfile(out_file):
        return jsonify({"error": "Filtered PCAP not found"}), 404
    return send_file(out_file, as_attachment=True, download_name=f"filtered_{run_id}.pcap")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
