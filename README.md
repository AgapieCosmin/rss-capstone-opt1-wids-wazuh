# Radio Systems Security - Lab Capstone (Option 1: Wi-Fi IDS Detection Pack for Wazuh)
Authors: Frunza-Verde Gabriel-Alexandru, Agapie Andrei-Cosmin | Environment: Wazuh v4.14.8 OVA | Sensor: widsensor-frunzaverde

## Files
- configs/: wids_capstone_decoder.xml, wids_capstone_rules_v1_untuned.xml, wids_capstone_rules_v2_tuned.xml, ossec_localfile_snippet.xml
- tests/: wids_corpus.tsv (48 labelled lines: 33 malicious/correlation, 15 benign)
- scripts/: run_regression.py, silent_sensor_watchdog.py, send_live_demo.sh
- results/: versions.txt, correlation_trigger_test.txt, regression_before_tuning.txt, regression_after_tuning.txt, tuning_diff.patch, wids-capstone-live.log, live_alerts.jsonl, live_alerts_summary.txt, silent_sensor_watchdog.log, mitre_observed.txt, cleanup_proof.txt
- screenshots/: Wazuh Dashboard evidence (live events, expanded alerts 100211 & 100204, saved searches)

## Run Order
1. sudo cp configs/wids_capstone_decoder.xml /var/ossec/etc/decoders/wids_capstone_decoder.xml
2. sudo cp configs/wids_capstone_rules_v1_untuned.xml /var/ossec/etc/rules/wids_capstone_rules.xml && sudo /var/ossec/bin/wazuh-analysisd -t
3. python3 scripts/run_regression.py --corpus tests/wids_corpus.tsv --label BEFORE_TUNING_V1
4. sudo cp configs/wids_capstone_rules_v2_tuned.xml /var/ossec/etc/rules/wids_capstone_rules.xml && sudo /var/ossec/bin/wazuh-analysisd -t
5. python3 scripts/run_regression.py --corpus tests/wids_corpus.tsv --label AFTER_TUNING_V2
6. Enable /var/log/wids-capstone.log in /var/ossec/etc/ossec.conf (see configs/ossec_localfile_snippet.xml) && sudo systemctl restart wazuh-manager
7. bash scripts/send_live_demo.sh
8. Dashboard Saved Searches (Last 24h):
   - rule.groups:wids_capstone
   - rule.groups:wids_capstone and rule.level >= 12
