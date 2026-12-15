# Developing NetSentinel

For working on NetSentinel itself. Installing and using it is in the
[README](../README.md); running it from source is under its
[From source](../README.md#from-source).

## Architecture

```
Scapy Capture → Queue → Worker Thread → IDS Engine       → Alert Verifier → Alert Manager → GUI
                                       → IOC Scanner      ↗                 → Correlator
                                       → Forensics Engine                   → Desktop Notify
                                       → Device Learner
                                       → Baseline Whitelist
                           ↓
                     ML Analysis Loop → Anomaly Detector → (alerts via same gateway)
                           ↓
                     PCAP Ring Buffer → On-demand export
```

All detection engines feed through a single verified alert gateway that enriches, verifies, and deduplicates before the user sees anything.

## Testing

```bash
# Everything (about 3,000 tests: tests/ and netmon_tests/; no network access)
python -m unittest discover -s . -p "test_*.py"

# What CI's lint step fails on
ruff check --select E9,F63,F7,F82,F401,F841 .

# Review mode, live detection, LAN threats, file scans, the network audit
python -m unittest tests/test_review.py tests/test_live_detection.py tests/test_lan_threats.py tests/test_scan_secrets.py tests/test_audit.py -v

# The attacks each rule exists for, and every false alarm fixed so far
python -m unittest tests/test_detection_corpus.py -v

# Regression tests for the v1.5.0 audit fixes
python -m unittest tests/test_regressions.py -v

# Coverage for modules the original suite never reached
python -m unittest tests/test_coverage.py -v

# TLS ClientHello parsing, fingerprinting and hostile input
python -m unittest tests/test_tls.py -v

# Presentation logic (formatting, thresholds, filtering)
python -m unittest tests/test_presentation.py -v

# Beaconing detection, including the jitter calibration
python -m unittest tests/test_beaconing.py -v

# DNS response analysis and its false-positive calibration
python -m unittest tests/test_dns_analysis.py -v

# Headless mode and the HTTP API
python -m unittest tests/test_headless.py -v

# End-to-end integration checks (real code paths, no capture required)
python tools/integration_check.py

# Generate live attack traffic against a running instance (separate terminal)
python tools/simulate_attacks.py --list
```

Quieting a false alarm? Add it to `tests/test_detection_corpus.py`'s false
alarms, and check the attacks there still alert. A new rule adds its attack
there.

CI runs the suite on Python 3.11 and 3.12 on Linux, and on 3.12 on Windows,
where the exe runs — see
[`.github/workflows/test.yml`](../.github/workflows/test.yml).

## Project Structure

```
NetSentinel/
├── main.py                   # Entry point, splash screen, admin elevation
├── src/
│   ├── app.py                # Application orchestrator
│   ├── capture.py            # Packet capture engine (Scapy + queue architecture)
│   ├── ids_engine.py         # 12-rule intrusion detection system
│   ├── ml_engine.py          # Isolation Forest + Welford baseline + beaconing
│   ├── forensics.py          # Credential scanning, protocol analysis (50+ patterns)
│   ├── forensics_db.py       # Encrypted credential vault (Fernet/AES-128)
│   ├── alert_verify.py       # Multi-factor alert verification and scoring
│   ├── alerts.py             # Alert storage, filtering, notification batching
│   ├── alert_correlator.py   # Groups alerts into incidents with escalation detection
│   ├── exposures.py          # Standing conditions, one entry per device and issue
│   ├── upload_history.py     # Uploads per program and destination per day
│   ├── device_learner.py     # Passive device discovery and classification
│   ├── baseline_whitelist.py # Learns normal traffic patterns automatically
│   ├── pcap_writer.py        # Ring buffer + PCAP export + continuous recording
│   ├── threat_intel.py       # Threat feed downloader and matcher
│   ├── vulns.py              # CISA KEV + NVD ranges, matched to device banners
│   ├── data_sources.py       # Every threat data source and its state
│   ├── ioc_scanner.py        # Indicators of compromise (process, port, behavior)
│   ├── net_detect.py         # Network environment auto-detection
│   ├── sensor.py             # Network sensor mode: connection direction, infrastructure
│   ├── activity.py           # Network use by device: sites and protocols, data/activity.json
│   ├── process_verify.py     # Deep process investigation (signatures, hashes)
│   ├── pcap_analyzer.py      # Offline PCAP file analysis
│   ├── feature_store.py      # Persistent ML feature vector storage
│   ├── tls_inspect.py        # ClientHello parsing: SNI, JA3/JA4, QUIC detection
│   ├── beaconing.py          # Jitter-tolerant periodicity scoring
│   ├── dns_analysis.py       # NXDOMAIN bursts, fast-flux, DGA heuristics
│   ├── headless.py           # Read-only HTTP API for GUI-less operation
│   ├── shutdown.py           # Clean stop from outside: --stop, the exe's own parent stopped
│   ├── presentation.py       # Pure formatting/threshold/filter logic (no tkinter)
│   ├── ipcache.py            # Cached IP address classification
│   ├── config.py             # Configuration management
│   └── gui.py                # tkinter dashboard (11 tabs)
├── tests/                    # Unit and regression tests (test_*.py) and their shared support
├── netmon_tests/             # Tests for netmon, the site-wide sensor
├── docs/                     # This file, NETWORK-SENSOR.md and NETWORK-USE.md (from the README), AUDIT.md (the v1.5.0 audit), REVIEW.md (the second-pass review)
├── tools/
│   ├── integration_check.py  # End-to-end checks against real code paths
│   └── simulate_attacks.py   # Traffic generator for manual verification
├── rules/                    # Detection rules (JSON) — loaded at startup
├── assets/                   # Icons
├── setup.bat                 # Windows one-click setup
├── build_exe.bat             # PyInstaller build script
└── requirements.txt
```
