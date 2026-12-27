# Guía Docente — Detección Defensiva de Zero-Days en IoT (NIS2 / ISO 27001 A.8.16, 16 h)

**Autor:** Alejandro Montejo de Luna  
**Enfoque:** 100 % defensivo (*Blue Team*). Sin código ofensivo ni payloads de ataque.  
**Dataset real (0 filas sintéticas):** UCI ML Repository #942 *RT-IoT2022* (CC BY 4.0) — 123.117 flujos Zeek reales.

## Estructura (4 sesiones × 4 h)

### Sesión 1 (4 h) — Auditoría ETL de Telemetría Zeek y Almacén Medallion
- Identificar duplicados exactos (`5.195`), columna muerta constante `bwd_URG_flag_count`, servicios sin mapear (`'-'`) y errata upstream `ARP_poisioning`.
- Validar las 8 aserciones SQL en `bronze_raw_flows`, `bronze_duplicate_quarantine`, `silver_unique_flows` y `gold_splits`.

### Sesión 2 (4 h) — Ilusión IID frente a *Leave-4-Zero-Days-Out*
- Por qué un `ROC-AUC ~0,999` en test IID resulta engañoso cuando 4 familias reales (`ARP_poisioning`, `DDOS_Slowloris`, `Metasploit_Brute_Force_SSH`, `NMAP_FIN_SCAN`) se ocultan del entrenamiento.
- Implementar el detector benign-only **PCA + Mahalanobis + error de reconstrucción** y compararlo con `GBT`, `IRLS` y el **híbrido GBT+PCA**.

### Sesión 3 (4 h) — Conformal 95 % y Onboarding de Dispositivos Inéditos (`Wipro_bulb`)
- Comparar Marginal vs Mondrian `95 %` sobre la clase minoritaria `y=0` (benigno IoT) y gestionar conjuntos vacíos mediante escalado `ESCALATE_TO_SOC_HITL`.
- Excluir `Wipro_bulb` del entrenamiento para demostrar el riesgo real de falsos bloqueos al incorporar nuevo hardware IoT.

### Sesión 4 (4 h) — Economía SOC Ilustrativa, API FastAPI y Defensa NIS2
- Evaluar las 6 políticas bajo tarifas ilustrativas (`€180 FN / €35 FP / €12 HITL`) y ajustar el cuantil `q` de PCA.
- Verificar el ledger SHA-256 (`iot-soc-ops verify-saved`), los 15 endpoints FastAPI y defender el dossier ISO 27001 A.8.16.
