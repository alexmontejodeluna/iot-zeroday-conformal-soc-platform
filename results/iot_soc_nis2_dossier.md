# Dossier Defensivo IoT SOC — NIS2 & ISO/IEC 27001 A.8.16 (`RT-IoT2022`)

- **Plataforma:** `iot-zeroday-conformal-soc-platform` v1.0.0 (**100 % defensiva, cero payloads ofensivos**)
- **Autor:** Alejandro Montejo de Luna
- **Fuente real (0 filas sintéticas):** UCI ML Repository #942 — RT-IoT2022 (Sharmila & Nagapadma 2023, CC BY 4.0). Defensive Zeek flow telemetry only (zero attack payloads).
- **Ledger SHA-256:** `63` eventos encadenados · `valid=True` · cabeza `fefbc159c41abc9c9d82fb8ced86a5b3f541b39d5cacb17059ee6bec9d931c4f`

## 1. Calidad de Telemetría Medallion SQLite
- Flujos Zeek brutos: **`123117`** (`0` sintéticos) → duplicados exactos en cuarentena: **`5195`** (4.22 %) → flujos únicos: **`117922`** (`12015` benignos / `105907` ataques).
- Columna muerta eliminada: `bwd_URG_flag_count` (siempre `0`). Servicio sin mapear `'-'`: `102861` filas. Errata upstream `ARP_poisioning` preservada en crudo: `7750` filas.

| Aserción SQL | Valor | Estado |
| --- | ---: | --- |
| `bronze_rows_ingested` | `123117` | `PASS` |
| `exact_duplicates_quarantined` | `5195` | `PASS` |
| `silver_unique_flows_clean` | `117922` | `PASS` |
| `dead_constant_col_bwd_urg_verified` | `0` | `PASS` |
| `zero_port_columns_in_behav_X` | `0` | `PASS` |
| `three_disjoint_splits` | `3` | `PASS` |
| `all_three_benign_iot_devices_present` | `3` | `PASS` |
| `zero_null_or_nan_duration_or_label` | `0` | `PASS` |

## 2. Ilusión IID vs *Leave-4-Zero-Days-Out* (`n=30164`, `8222` zero-days)
- En test IID, `behav_29_gbt_platt` parece casi perfecto (**ROC `0.9992`**, ECE `0.0035`).
- Al ocultar **4 familias reales de ataque** (`ARP_poisioning, DDOS_Slowloris, Metasploit_Brute_Force_SSH, NMAP_FIN_SCAN`), GBT supervisado cae a **`31.72` %** de recall zero-day, mientras el híbrido **GBT + PCA/Mahalanobis benign-only** recupera **`81.95` %** (ROC **`0.9874`**).

| Detector | ROC-AUC | FPR Benigno | Recall Conocidos | Recall Zero-Day |
| --- | ---: | ---: | ---: | ---: |
| `syn_flood_rule` | 0.832 | 0.08% | 93.41% | **2.46%** |
| `port_leaky_gbt` | 0.9804 | 0.37% | 99.98% | **31.76%** |
| `supervised_behav_gbt` | 0.9807 | 0.37% | 99.98% | **31.72%** |
| `supervised_behav_irls` | 0.9116 | 0.83% | 99.98% | **31.31%** |
| `benign_pca_mahal` | 0.9852 | 5.66% | 99.99% | **81.95%** |
| `hybrid_gbt_plus_pca` | 0.9874 | 5.66% | 99.99% | **81.95%** |

## 3. Conformal 95 % (`α=0,05`) y Onboarding de Dispositivo Inédito (`Wipro_bulb`)
- **Marginal 95 %:** `y=0` (benigno IoT) `0.7542` · `y=1` `0.973` · vacíos `4.88` % (política `ESCALATE_TO_SOC_HITL`).
- **Mondrian 95 %:** `y=0` **`0.9488`** · `y=1` **`0.9495`** · vacíos `4.73` %.
- **Onboarding inédito `Wipro_bulb` (`n=219`):** FPR **`53.42` %** (GBT conductual) y **`60.27` %** (GBT con puertos).

## 4. Coste SOC Ilustrativo (`n=30164`)
Tarifas defensivas SOC/NIS2 100 % ilustrativas (pedagógicas): ataque IoT no detectado FN €180, bloqueo falso de sensor FP €35, triaje analista L2 HITL €12 (descarta 85% FP, confirma 90% zero-days).

| Política | FN | FP | HITL | Pérdida Total (€) |
| --- | ---: | ---: | ---: | ---: |
| `allow_all` | 27760.0 | 0.0 | 0 | €4,996,800.00 |
| `syn_flood_rule` | 9307.0 | 2.0 | 0 | €1,675,330.00 |
| `supervised_behav_gbt` | 5618.0 | 9.0 | 0 | €1,011,555.00 |
| `supervised_behav_irls` | 5651.0 | 20.0 | 0 | €1,017,880.00 |
| `hybrid_gbt_pca_autoblock` | 1485.0 | 136.0 | 0 | €272,060.00 |
| `hybrid_gbt_pca_hitl_triage` | 1898.3 | 28.1 | 4260 | €393,795.75 |

## 5. Consistencia por Dispositivo IoT Benigno (IID)
- Brecha `ΔFPR`: **`52.03 pp (FAIL) → 6.58 pp (REVIEW_REQUIRED)`**.

| Dispositivo | `n_cal` | `n_test` | FPR Global | FPR Calibrado |
| --- | ---: | ---: | ---: | ---: |
| `Thing_Speak` | 1531 | 1531 | 5.36% | **4.05%** |
| `MQTT_Publish` | 828 | 829 | 0.24% | **0.24%** |
| `Wipro_bulb` | 44 | 44 | 52.27% | **6.82%** |

## 6. Caso Real Explicado (`IOT-020352`, `DDOS_Slowloris`)
- Probabilidad GBT supervisado: `0.1432` · PCA/Mahalanobis: **`0.9359`** · Híbrido: **`0.9359`**.
