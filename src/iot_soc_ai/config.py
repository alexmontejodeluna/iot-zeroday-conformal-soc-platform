"""Configuration constants for iot-zeroday-conformal-soc-platform (defensive Blue-Team)."""

from __future__ import annotations

PLATFORM_NAME = "iot-zeroday-conformal-soc-platform"
VERSION = "1.0.0"
AUTHOR = "Alejandro Montejo de Luna"
SEED = 2026

UCI_ZIP_URL = "https://archive.ics.uci.edu/static/public/942/rt-iot2022.zip"
RAW_CSV_REL = "data/raw/uci942_rt_iot2022.csv"
SLICE_CSV_REL = "examples/sample_uci942_slice.csv"

BENIGN_CLASSES = ("Thing_Speak", "MQTT_Publish", "Wipro_bulb")
# Note: preserves exact upstream UCI spelling 'ARP_poisioning' for transparent traceability
ZERO_DAY_CLASSES = ("ARP_poisioning", "DDOS_Slowloris", "Metasploit_Brute_Force_SSH", "NMAP_FIN_SCAN")
PROTO_GROUPS = ("tcp", "udp", "icmp")

BEHAV_RAW_COLS = [
    "flow_duration",
    "fwd_pkts_tot",
    "bwd_pkts_tot",
    "fwd_data_pkts_tot",
    "bwd_data_pkts_tot",
    "fwd_pkts_per_sec",
    "bwd_pkts_per_sec",
    "flow_pkts_per_sec",
    "down_up_ratio",
    "fwd_header_size_tot",
    "bwd_header_size_tot",
    "flow_FIN_flag_count",
    "flow_SYN_flag_count",
    "flow_RST_flag_count",
    "fwd_PSH_flag_count",
    "bwd_PSH_flag_count",
    "flow_ACK_flag_count",
    "fwd_pkts_payload.avg",
    "bwd_pkts_payload.avg",
    "flow_pkts_payload.avg",
    "flow_iat.avg",
    "flow_iat.std",
    "active.avg",
    "idle.avg",
    "fwd_init_window_size",
    "bwd_init_window_size",
]

FEATURE_NAMES = [c.replace(".", "_").lower() for c in BEHAV_RAW_COLS] + ["proto_tcp", "proto_udp", "proto_icmp"]
PORT_EXTRA_NAMES = ["id_orig_p", "id_resp_p"]

# Illustrative defensive NIS2 / IoT SOC tariffs (100% pedagogical values)
FN_INTRUSION_EUR = 180.0   # Missed IoT attack / lateral movement cost
FP_IOT_BLOCK_EUR = 35.0    # False block on benign IoT sensor
HITL_TRIAGE_EUR = 12.0     # L2 SOC review for PCA-only / uncertain alerts
CONFORMAL_ALPHA = 0.05     # 95% target coverage

RESULTS_DIR = "results"
ASSETS_DIR = "assets"
DOCS_DIR = "docs"
WAREHOUSE_FILENAME = "iot_warehouse.sqlite"
LEDGER_FILENAME = "audit_ledger.sqlite"
METRICS_FILENAME = "metrics.json"
SERVING_MODEL_FILENAME = "serving_model.json"
DOSSIER_FILENAME = "iot_soc_nis2_dossier.md"
