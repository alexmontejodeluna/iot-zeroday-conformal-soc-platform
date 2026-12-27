# Arquitectura Defensiva — `iot-zeroday-conformal-soc-platform`

**Autor:** Alejandro Montejo de Luna

1. **Ingesta y Medallion SQLite (`src/iot_soc_ai/data/loader.py`)**
   - `123.117` flujos reales `RT-IoT2022` (slice offline de `300` filas en `examples/sample_uci942_slice.csv` cubriendo las 12 clases reales, `icmp` y duplicados).
   - `29` atributos conductuales Zeek (excluyendo puertos `id.orig_p`, `id.resp_p` y columna muerta `bwd_URG_flag_count`).
   - `8/8` aserciones SQL automatizadas.

2. **Modelos en NumPy puro (`src/iot_soc_ai/models/`)**
   - Supervisados: `IRLSLogisticRegression`, `FastBinnedGBTClassifier`, `PlattCalibrator`, `IsotonicPAVACalibrator`.
   - No supervisado benign-only: `BenignPCAMahalanobisDetector` (SVD PCA 12 componentes + Mahalanobis + error de reconstrucción).
   - Incertidumbre: `SplitConformalClassifier` (Marginal y Mondrian `95 %`, política explícita de vacíos `ESCALATE_TO_SOC_HITL`).

3. **Trazabilidad, API y Studio Offline**
   - Ledger SQLite SHA-256 (`>= 60` filas).
   - FastAPI (`15` endpoints) + Docker/`docker-compose.yml` + CLI `iot-soc-ops` (`8` subcomandos).
   - Studio HTML5 offline de 7 pestañas en `docs/index.html`.
