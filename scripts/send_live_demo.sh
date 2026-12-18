#!/usr/bin/env bash
# Injects a complete live sequence (single events, both correlations, benign
# noise, and heartbeats followed by silence) into /var/log/wids-capstone.log.
set -euo pipefail

LOG="/var/log/wids-capstone.log"
HOST="widsensor-frunzaverde"

emit() {
  local ts
  ts="$(date '+%b %e %H:%M:%S')"
  printf '%s %s WIDS_CAP: %s\n' "$ts" "$HOST" "$1" | sudo tee -a "$LOG" >/dev/null
}

echo "[LIVE] 1) Benign noise (should stay silent: 100205 & 100206)"
emit "event=heartbeat bssid=none ssid=none channel=none count=0 sec=none srcmac=none status=ok"
emit "event=deauth_flood bssid=EE:EE:EE:00:00:99 ssid=eduroam channel=6 count=3 sec=WPA2 srcmac=55:55:55:55:55:99 status=ok"
sleep 3

echo "[LIVE] 2) Single events (100201, 100202, 100203)"
emit "event=unknown_bssid bssid=AA:10:20:30:40:01 ssid=Free_Campus_WiFi channel=1 count=0 sec=OPEN srcmac=none status=ok"
emit "event=ssid_security_mismatch bssid=AA:10:20:30:40:02 ssid=eduroam channel=11 count=0 sec=OPEN srcmac=none status=ok"
emit "event=channel_change bssid=AA:10:20:30:40:03 ssid=UPB-Lab channel=6 count=0 sec=WPA2 srcmac=none status=ok"
sleep 3

echo "[LIVE] 3) Correlation 100210: 5x deauth_flood on same BSSID (4x 100200 + 1x 100210)"
for i in 1 2 3 4 5 6; do
  emit "event=deauth_flood bssid=BB:20:30:40:50:01 ssid=eduroam channel=6 count=$((100 + i * 10)) sec=WPA2 srcmac=11:22:33:44:55:01 status=ok"
  sleep 3
done

echo "[LIVE] 4) Correlation 100211: different events on same BSSID (100201 -> 100211)"
emit "event=unknown_bssid bssid=CC:30:40:50:60:01 ssid=eduroam channel=11 count=0 sec=OPEN srcmac=none status=ok"
sleep 3
emit "event=ssid_security_mismatch bssid=CC:30:40:50:60:01 ssid=eduroam channel=11 count=0 sec=OPEN srcmac=none status=ok"
sleep 3

echo "[LIVE] 5) Stretch Goal 2: 2 heartbeats every 3s, then sensor goes silent (watchdog timeout=15s)"
sudo python3 ~/wids-capstone/scripts/silent_sensor_watchdog.py --timeout 15 --max-wait 35 \
  | tee ~/wids-capstone/results/silent_sensor_watchdog.log &
WD_PID=$!
sleep 2
emit "event=heartbeat bssid=none ssid=none channel=none count=0 sec=none srcmac=none status=ok_seq1"
sleep 3
emit "event=heartbeat bssid=none ssid=none channel=none count=0 sec=none srcmac=none status=ok_seq2"
echo "[LIVE] Sensor stopped sending heartbeats — waiting for watchdog to emit sensor_offline..."
wait "$WD_PID"

echo "[LIVE] Done! Waiting 5s for Wazuh indexer..."
sleep 5
