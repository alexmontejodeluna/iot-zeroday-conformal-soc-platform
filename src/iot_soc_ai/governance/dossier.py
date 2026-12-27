"""Automated defensive NIS2 & ISO/IEC 27001 A.8.16 IoT SOC dossier (Spanish)."""

from __future__ import annotations

from typing import Any


def render_dossier(metrics: dict[str, Any]) -> str:
    ds = metrics["dataset"]
    bm = metrics["benchmark"]
    zd = bm["zeroday_benchmark"]
    cf = bm["conformal"]
    wp = bm["wipro_onboarding"]
    ec = metrics["economics"]
    eq = metrics["fairness"]
    ex = metrics["explainability"]
    led = metrics["ledger"]

    assert_rows = "\n".join(
        f"| `{a['name']}` | `{a['value']}` | `{'PASS' if a['passed'] else 'FAIL'}` |"
        for a in metrics["sql_assertions"]
    )
    zd_rows = "\n".join(
        f"| `{k}` | {v['roc_auc']} | {v['benign_fpr_pct']}% | {v['known_recall_pct']}% | **{v['zeroday_recall_pct']}%** |"
        for k, v in zd["detectors"].items()
    )
    econ_rows = "\n".join(
        f"| `{v['policy']}` | {v['missed_attacks_fn']} | {v['false_blocks_fp']} | {v['hitl_reviewed']} | €{v['total_loss_eur']:,.2f} |"
        for v in ec["policies"].values()
    )
    dev_rows = "\n".join(
        f"| `{r['device']}` | {r['cal_rows']} | {r['test_rows']} | {r['raw_fpr_pct']}% | **{r['mit_fpr_pct']}%** |"
        for r in eq["by_benign_device"]["groups"]
    )

    return f"""# Dossier Defensivo IoT SOC — NIS2 & ISO/IEC 27001 A.8.16 (`RT-IoT2022`)

- **Plataforma:** `{metrics['platform']}` v{metrics['version']} (**100 % defensiva, cero payloads ofensivos**)
- **Autor:** {metrics['author']}
- **Fuente real (0 filas sintéticas):** {ds['source']}
- **Ledger SHA-256:** `{led['rows']}` eventos encadenados · `valid={led['valid']}` · cabeza `{led['head_hash']}`

## 1. Calidad de Telemetría Medallion SQLite
- Flujos Zeek brutos: **`{ds['total_raw_rows']}`** (`0` sintéticos) → duplicados exactos en cuarentena: **`{ds['exact_duplicates_quarantined']}`** ({ds['duplicate_pct']} %) → flujos únicos: **`{ds['unique_flows']}`** (`{ds['benign_flows']}` benignos / `{ds['attack_flows']}` ataques).
- Columna muerta eliminada: `{ds['dead_constant_col_dropped']}` (siempre `0`). Servicio sin mapear `'-'`: `{ds['unmapped_service_dash_rows']}` filas. Errata upstream `ARP_poisioning` preservada en crudo: `{ds['upstream_arp_typo_rows']}` filas.

| Aserción SQL | Valor | Estado |
| --- | ---: | --- |
{assert_rows}

## 2. Ilusión IID vs *Leave-4-Zero-Days-Out* (`n={zd['test_rows']}`, `{zd['zeroday_flows']}` zero-days)
- En test IID, `behav_29_gbt_platt` parece casi perfecto (**ROC `{bm['iid_models']['behav_29_gbt_platt']['roc_auc']}`**, ECE `{bm['iid_models']['behav_29_gbt_platt']['ece']}`).
- Al ocultar **4 familias reales de ataque** (`{', '.join(zd['held_out_families'])}`), GBT supervisado cae a **`{zd['detectors']['supervised_behav_gbt']['zeroday_recall_pct']}` %** de recall zero-day, mientras el híbrido **GBT + PCA/Mahalanobis benign-only** recupera **`{zd['detectors']['hybrid_gbt_plus_pca']['zeroday_recall_pct']}` %** (ROC **`{zd['detectors']['hybrid_gbt_plus_pca']['roc_auc']}`**).

| Detector | ROC-AUC | FPR Benigno | Recall Conocidos | Recall Zero-Day |
| --- | ---: | ---: | ---: | ---: |
{zd_rows}

## 3. Conformal 95 % (`α=0,05`) y Onboarding de Dispositivo Inédito (`Wipro_bulb`)
- **Marginal 95 %:** `y=0` (benigno IoT) `{cf['marginal']['coverage_y0']}` · `y=1` `{cf['marginal']['coverage_y1']}` · vacíos `{cf['marginal']['empty_set_pct']}` % (política `ESCALATE_TO_SOC_HITL`).
- **Mondrian 95 %:** `y=0` **`{cf['mondrian']['coverage_y0']}`** · `y=1` **`{cf['mondrian']['coverage_y1']}`** · vacíos `{cf['mondrian']['empty_set_pct']}` %.
- **Onboarding inédito `Wipro_bulb` (`n={wp['unseen_flows']}`):** FPR **`{wp['behavioral_gbt_fpr_pct']}` %** (GBT conductual) y **`{wp['port_leaky_gbt_fpr_pct']}` %** (GBT con puertos).

## 4. Coste SOC Ilustrativo (`n={ec['assumptions']['zeroday_test_rows']}`)
{ec['disclaimer']}

| Política | FN | FP | HITL | Pérdida Total (€) |
| --- | ---: | ---: | ---: | ---: |
{econ_rows}

## 5. Consistencia por Dispositivo IoT Benigno (IID)
- Brecha `ΔFPR`: **`{eq['by_benign_device']['raw_delta_fpr_pp']} pp ({eq['by_benign_device']['raw_verdict']}) → {eq['by_benign_device']['mit_delta_fpr_pp']} pp ({eq['by_benign_device']['mit_verdict']})`**.

| Dispositivo | `n_cal` | `n_test` | FPR Global | FPR Calibrado |
| --- | ---: | ---: | ---: | ---: |
{dev_rows}

## 6. Caso Real Explicado (`{ex['case_study']['flow_id']}`, `{ex['case_study']['attack_type']}`)
- Probabilidad GBT supervisado: `{ex['case_study']['supervised_gbt_prob']}` · PCA/Mahalanobis: **`{ex['case_study']['pca_mahal_prob']}`** · Híbrido: **`{ex['case_study']['hybrid_prob']}`**.
"""
