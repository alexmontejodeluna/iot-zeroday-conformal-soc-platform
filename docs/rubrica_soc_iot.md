# Rúbrica de Evaluación y Defensa Oral — IoT SOC Defensivo (100 puntos)

**Autor:** Alejandro Montejo de Luna

| Criterio | Puntos | Evidencia |
| --- | ---: | --- |
| 1. Calidad de telemetría Zeek y Medallion SQLite | 20 | 8/8 aserciones SQL `PASS`, eliminación de `bwd_URG_flag_count` y exclusión de puertos. |
| 2. Generalización *Leave-4-Zero-Days-Out* | 20 | Comparativa rigurosa entre GBT supervisado, PCA benign-only e híbrido GBT+PCA por familia. |
| 3. Conformal 95 % y onboarding `Wipro_bulb` | 20 | Rescate de cobertura `y=0`, política de vacíos HITL y cuantificación del FPR en hardware inédito. |
| 4. Economía SOC ilustrativa y equidad por dispositivo | 20 | Barrido del cuantil `q` y calibración por dispositivo IoT benigno + protocolos `TCP/UDP/ICMP`. |
| 5. Trazabilidad SHA-256, API, CI y defensa oral | 20 | `iot-soc-ops verify-saved` verde, 20/20 pytest y defensa NIS2/ISO 27001 A.8.16. |

## Preguntas para defensa oral
1. ¿Por qué un `ROC-AUC` de `0,999` en test IID no garantiza protección ante familias de ataque no vistas?
2. ¿Cómo complementa un detector SVD PCA+Mahalanobis entrenado solo con tráfico benigno a un clasificador supervisado GBT?
3. ¿Qué riesgo operativo implica conectar un dispositivo IoT nuevo (`Wipro_bulb`) a un IDS entrenado sin su línea base?
4. ¿Por qué los conjuntos conformales vacíos deben escalarse a `ESCALATE_TO_SOC_HITL` y nunca descartarse silenciosamente?
