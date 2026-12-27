# `iot-zeroday-conformal-soc-platform` v1.0.0

**100% defensive real-data IoT SOC platform** on **UCI ML Repository #942 — RT-IoT2022** (*Sharmila & Nagapadma 2023*, CC BY 4.0): **123,117 real Zeek flow telemetry records (`117,922` unique, `0` synthetic rows, zero offensive payloads)** — exposing why `0.9992` IID ROC-AUC collapses to **`31.72%` recall on 4 unseen Zero-Day families (`0.0%` SSH brute-force)**, rescuing detection to **`81.95%` (`100.0%` Slowloris, `94.44%` SSH)** with a pure-NumPy **Benign-Only SVD PCA + Mahalanobis** hybrid detector, rescuing benign IoT coverage with **Mondrian 95% conformal** (`75.4% → 94.9%`, empty sets escalated to HITL), exposing rare/unseen **`Wipro_bulb` (`53.42%` FPR)** onboarding risk, and shipping a 15-endpoint Dockerized FastAPI, 8-command CLI, SHA-256 ledger, 16 h Spanish teaching kit, and 7-tab offline GitHub Pages Studio.

**Author:** Alejandro Montejo de Luna · **License:** MIT · **[Interactive offline Studio (ES)](https://alexmontejodeluna.github.io/iot-zeroday-conformal-soc-platform/)** · **[16h teaching guide (ES)](docs/guia_docente_16h.md)**

> **Defensive Scope & Honest Caveats:**
> - **100% Blue-Team telemetry defense:** uses only public flow summary statistics from UCI #942 (`CC BY 4.0`). No attack scripts, exploit code, or offensive payloads anywhere.
> - **Upstream spelling preserved:** UCI #942 spells one class `ARP_poisioning` (`7,750` raw rows); preserved verbatim for traceability.
> - **Illustrative NIS2 SOC tariffs:** `€180 FN / €35 FP / €12 HITL` are pedagogical unit values for illustrating defensive threshold trade-offs.

![Zero-Day Recall & Illustrative Defensive SOC Loss](assets/iot_zeroday_and_soc_cost.png)

## Key Verified Results (`results/metrics.json`)

| Audit / Benchmark | Verified Result |
| --- | --- |
| **Medallion SQLite ETL** | `123,117` raw Zeek flows → **`5,195` exact duplicates quarantined (`4.22%`)** → **`117,922` unique flows** (`12,015` benign `10.19%`, `105,907` attacks `89.81%`). Dead constant `bwd_URG_flag_count` removed; `102,861` `service='-'` & `7,750` `ARP_poisioning` audited. **`8/8` SQL assertions `PASS`**. |
| **IID Holdout (`n=23,588`)** | `syn_flood_rule`: `0.9314` ROC · `behav_29_irls_platt`: `0.9932` (`0.0128` ECE) · **`behav_29_gbt_platt`**: **`0.9992` ROC / `0.9999` PR / `0.0035` ECE** (PAVA `0.0009`, port-leaky `0.9993`). **5-fold CV (`30k` sample):** `IRLS 0.9949 ± 0.0012` vs `GBT 0.9988 ± 0.0002`. |
| **Leave-4-Zero-Days-Out (`n=30,164`, `8,222` unseen)** | Hidden families: `ARP_poisioning`, `DDOS_Slowloris`, `Metasploit_Brute_Force_SSH`, `NMAP_FIN_SCAN`. `syn_flood_rule`: **`2.46%`** ZD · `supervised_behav_gbt`: **`31.72%`** ZD (`0.0%` SSH, `30.71%` ARP, `45.4%` Slowloris) · `supervised_behav_irls`: **`31.31%`** ZD · **`hybrid_gbt_plus_pca`**: **`0.9874` ROC / `0.9989` PR / `99.99%` Known / `81.95%` Zero-Day** (`80.6%` ARP, **`100.0%` Slowloris**, **`94.44%` SSH**, **`89.29%` FIN** at `5.66%` benign FPR). |
| **Conformal `95%` (`α=0.05`, empty→HITL)** | **Marginal:** `y=0` (benign IoT) **`75.42%`**, `y=1` `97.30%`, `4.88%` empty→HITL vs **Mondrian:** **`y=0 94.88%`**, `y=1 94.95%`, `4.73%` empty→HITL (`ESCALATE_TO_SOC_HITL`). |
| **Unseen `Wipro_bulb` Onboarding (`n=219`)** | Excluding `Wipro_bulb` from training caused **`53.42%` FPR** (behavioral GBT) and **`60.27%` FPR** (port-leaky GBT) — proving baseline profiling is mandatory before enforcing blocking on new IoT hardware. |
| **Illustrative NIS2 SOC Loss (`n=30,164`)** | `allow_all`: **`€4,996,800`** · `syn_flood_rule`: `€1,675,330` · `supervised_behav_gbt`: **`€1,011,555`** · **`hybrid_gbt_pca_autoblock`: `€272,060`** (`−73.1%` vs GBT, `−94.6%` vs allow-all) · `hybrid_gbt_pca_hitl_triage`: `€393,795.75` (`4,260` L2 reviews cutting FP `136.0 → 28.1`). |
| **Benign IoT Device Consistency (`One-Sided Cap`)** | `Thing_Speak`: `5.36% → 4.05%` · `MQTT_Publish`: **`0.24% → 0.24%`** *(fixed quantile-tie trap!)* · `Wipro_bulb`: **`52.27% → 6.82%`** (`ΔFPR 52.03 pp FAIL → 6.58 pp REVIEW_REQUIRED`). |
| **Protocol Slices (IID)** | `TCP` (`n=21,112`): `0.9996` ROC, `2.92%` FPR · `UDP` (`n=2,471`): `0.9942` ROC, `6.89%` FPR · `ICMP` (`n=5`, small sample): `60.0%` benign FPR (`small_sample_note: true`). |
| **Caught Zero-Day Case (`IOT-020352`)** | Unseen `DDOS_Slowloris`: supervised GBT scored **`14.32%`** (missed!) vs Benign PCA+Mahalanobis **`93.59%`** (caught via `fwd_data_pkts_tot −4.66σ`, `bwd_pkts_tot −3.85σ`, `flow_syn_flag_count +2.76σ`). |
| **Traceability Ledger** | SQLite SHA-256 hash chain: **`63` rows · `valid=true`** · head `fefbc159c41abc9c...` (verified by `iot-soc-ops verify-saved` & CI). |

![Calibration, Mondrian 95%, Unseen Wipro_bulb & 5-Fold CV](assets/iot_conformal_and_wipro_shift.png)

![Device FPR Calibration, Protocol Slices & Hybrid PCA Explanation](assets/iot_device_equity_and_explain.png)

## Quickstart

```bash
python -m pip install -e ".[dev]"
iot-soc-ops run          # Downloads UCI #942 once into data/raw/, builds SQLite, models, charts & Studio
iot-soc-ops verify-saved # Verifies saved metrics, 8 SQL assertions, SHA-256 ledger, 3 PNGs & docs/index.html
python -m pytest -v --basetemp=.tmp_pytest
```

### API & Docker (`15` FastAPI endpoints)

```bash
docker compose up --build
# /health, /dataset/summary, /dataset/assertions, /models/iid-benchmark,
# /models/zeroday-benchmark, /models/cv-5fold, /models/wipro-onboarding,
# /conformal/summary, /economics/soc-loss, /equity/devices, /equity/protocols,
# /explain/global, /explain/case, /ledger/verify, POST /predict/flow
```

## Documentation (Español)

- [Guía docente 16 h (`docs/guia_docente_16h.md`)](docs/guia_docente_16h.md)
- [Arquitectura defensiva NIS2 (`docs/arquitectura_iot_nis2.md`)](docs/arquitectura_iot_nis2.md)
- [Rúbrica 100 pts (`docs/rubrica_soc_iot.md`)](docs/rubrica_soc_iot.md)
- [Dossier NIS2 automático (`results/iot_soc_nis2_dossier.md`)](results/iot_soc_nis2_dossier.md)
- [Studio interactivo offline (`docs/index.html`)](docs/index.html)

## Citation

> B. S. Sharmila and R. Nagapadma (2023). *RT-IoT2022.* UCI Machine Learning Repository #942 (`CC BY 4.0`). https://doi.org/10.24432/C5P338
