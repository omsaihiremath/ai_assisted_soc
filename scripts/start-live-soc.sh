#!/bin/bash

AI_SOC_HOME="${AI_SOC_HOME:-$HOME/ai-soc-project}"
MONITOR_IFACE="${MONITOR_IFACE:-enp4s0}"

cd "$AI_SOC_HOME/backend" || exit 1

echo "=== AI-SOC LIVE MONITORING ==="

echo "[1] Checking Snort..."
systemctl is-active snort

echo "[2] Checking Ollama..."
systemctl is-active ollama

echo "[3] Checking Grafana..."
systemctl is-active grafana-server

echo "[4] Checking Grafana synchronization..."
systemctl is-active ai-soc-grafana-sync

echo "[5] Checking network..."
ip -br addr show "$MONITOR_IFACE"

echo "[6] Starting live collector..."
python3 live_alert_collector.py &
COLLECTOR_PID=$!

echo "[7] Starting AI worker..."
python3 ai_worker.py &
WORKER_PID=$!

echo
echo "[+] AI-SOC components launched."
echo "[*] Press Ctrl+C to stop the collector and worker."

cleanup() {
    kill "$COLLECTOR_PID" "$WORKER_PID" 2>/dev/null
    wait "$COLLECTOR_PID" "$WORKER_PID" 2>/dev/null
}

trap cleanup INT TERM EXIT

wait
