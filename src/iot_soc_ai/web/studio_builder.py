"""Generate self-contained 7-tab offline Spanish Defensive IoT SOC Studio (docs/index.html)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def build_studio_html(metrics: dict[str, Any], serving: dict[str, Any], docs_dir: Path) -> Path:
    docs_dir.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"m": metrics, "s": serving}, ensure_ascii=False)
    html = f"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>RT-IoT2022 Zero-Day Defensive SOC Studio — Alejandro Montejo de Luna</title>
<style>
  :root {{ --bg:#0b1220; --card:#111c33; --border:#243456; --txt:#e2e8f0; --muted:#94a3b8; --blue:#38bdf8; --teal:#2dd4bf; --amber:#fbbf24; --red:#f87171; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:Inter,system-ui,sans-serif; background:var(--bg); color:var(--txt); line-height:1.5; }}
  header {{ padding:22px 28px; border-bottom:1px solid var(--border); background:linear-gradient(120deg,#0f172a,#1e293b); }}
  header h1 {{ margin:0 0 4px; font-size:21px; }}
  header p {{ margin:0; color:var(--muted); font-size:13px; }}
  nav {{ display:flex; flex-wrap:wrap; gap:8px; padding:12px 28px; border-bottom:1px solid var(--border); background:#0f172a; }}
  nav button {{ background:#162440; color:var(--txt); border:1px solid var(--border); padding:8px 13px; border-radius:8px; cursor:pointer; font-weight:600; font-size:13px; }}
  nav button.active {{ background:#0f766e; border-color:#2dd4bf; color:#fff; }}
  main {{ max-width:1180px; margin:20px auto; padding:0 20px 40px; }}
  .panel {{ display:none; }} .panel.active {{ display:block; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:14px; margin-bottom:18px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; margin-bottom:14px; }}
  .kpi {{ font-size:25px; font-weight:800; color:var(--teal); margin-top:4px; }}
  .label {{ color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.04em; }}
  table {{ width:100%; border-collapse:collapse; margin-top:8px; font-size:13px; }}
  th,td {{ text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); }}
  th {{ color:var(--blue); font-size:12px; text-transform:uppercase; }}
  .pill {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:11px; font-weight:700; }}
  .pass {{ background:#064e3b; color:#6ee7b7; }} .fail {{ background:#7f1d1d; color:#fca5a5; }} .warn {{ background:#78350f; color:#fde68a; }}
  input[type=range] {{ width:100%; }}
  footer {{ text-align:center; color:var(--muted); font-size:12px; padding:18px; border-top:1px solid var(--border); }}
</style>
</head>
<body>
<header>
  <h1>iot-zeroday-conformal-soc-platform <span style="font-size:13px;color:var(--teal)">v1.0.0</span></h1>
  <p>UCI #942 RT-IoT2022 (123.117 flujos Zeek reales, <strong>0 sintéticas</strong>) · 100 % defensivo NIS2 / ISO 27001 A.8.16 · Zero-Day PCA+Mahalanobis — <strong>Alejandro Montejo de Luna</strong></p>
</header>
<nav id="tabs">
  <button class="active" data-t="overview">1. Resumen &amp; ETL</button>
  <button data-t="zeroday">2. Zero-Day &amp; Híbrido</button>
  <button data-t="shift">3. Conformal &amp; Wipro</button>
  <button data-t="econ">4. Coste SOC NIS2</button>
  <button data-t="devices">5. Dispositivos &amp; Protocolos</button>
  <button data-t="explain">6. Explicabilidad</button>
  <button data-t="scorer">7. Simulador Flujo IoT</button>
</nav>
<main>
  <section id="overview" class="panel active"></section>
  <section id="zeroday" class="panel"></section>
  <section id="shift" class="panel"></section>
  <section id="econ" class="panel"></section>
  <section id="devices" class="panel"></section>
  <section id="explain" class="panel"></section>
  <section id="scorer" class="panel"></section>
</main>
<footer>© 2026 Alejandro Montejo de Luna · Telemetría defensiva UCI #942 (CC BY 4.0) · Sin payloads ofensivos</footer>
<script>
const D = {payload};
const m = D.m, s = D.s;
const ds = m.dataset, bm = m.benchmark, zd = bm.zeroday_benchmark, ec = m.economics, eq = m.fairness, ex = m.explainability;

document.querySelectorAll('#tabs button').forEach(b => b.onclick = () => {{
  document.querySelectorAll('#tabs button,.panel').forEach(e => e.classList.remove('active'));
  b.classList.add('active'); document.getElementById(b.dataset.t).classList.add('active');
}});

const gbtZd = zd.detectors.supervised_behav_gbt, hybZd = zd.detectors.hybrid_gbt_plus_pca;
document.getElementById('overview').innerHTML = `
  <div class="grid">
    <div class="card"><div class="label">Flujos Zeek reales (0 sintéticas)</div><div class="kpi">${{ds.total_raw_rows.toLocaleString()}}</div><div style="color:var(--muted);font-size:12px">${{ds.unique_flows.toLocaleString()}} únicos · ${{ds.exact_duplicates_quarantined.toLocaleString()}} dupes (${{ds.duplicate_pct}}%)</div></div>
    <div class="card"><div class="label">Ilusión IID vs Zero-Day</div><div class="kpi">${{bm.iid_models.behav_29_gbt_platt.roc_auc.toFixed(4)}} → ${{gbtZd.zeroday_recall_pct}}%</div><div style="color:var(--muted);font-size:12px">GBT cae ante 4 ataques inéditos</div></div>
    <div class="card"><div class="label">Rescate Híbrido GBT+PCA</div><div class="kpi">${{hybZd.zeroday_recall_pct}}% ZD</div><div style="color:var(--muted);font-size:12px">ROC ${{hybZd.roc_auc}} · Conocidos ${{hybZd.known_recall_pct}}% · FPR ${{hybZd.benign_fpr_pct}}%</div></div>
    <div class="card"><div class="label">Ledger SHA-256</div><div class="kpi">${{m.ledger.rows}} filas</div><div style="color:var(--muted);font-size:12px">${{m.ledger.valid?'OK':'ERROR'}} · ${{m.ledger.head_hash.slice(0,12)}}…</div></div>
  </div>
  <div class="card"><h3>Aserciones SQL Medallion (8/8)</h3><table><tr><th>Aserción</th><th>Valor</th><th>Estado</th></tr>${{m.sql_assertions.map(a=>`<tr><td><code>${{a.name}}</code></td><td>${{a.value}}</td><td><span class="pill ${{a.passed?'pass':'fail'}}">${{a.passed?'PASS':'FAIL'}}</span></td></tr>`).join('')}}</table></div>`;

document.getElementById('zeroday').innerHTML = `
  <div class="card"><h3>Leave-4-Zero-Days-Out (${{zd.zeroday_flows.toLocaleString()}} flujos inéditos)</h3>
    <table><tr><th>Detector</th><th>ROC-AUC</th><th>FPR Benigno</th><th>Recall Conocidos</th><th>Recall Zero-Day</th></tr>
      ${{Object.values(zd.detectors).map(d=>`<tr><td><code>${{d.detector}}</code></td><td>${{d.roc_auc}}</td><td>${{d.benign_fpr_pct}}%</td><td>${{d.known_recall_pct}}%</td><td><strong>${{d.zeroday_recall_pct}}%</strong></td></tr>`).join('')}}
    </table></div>
  <div class="card"><h3>Desglose por familia zero-day (<code>*ARP_poisioning</code> ortografía original UCI)</h3>
    <table><tr><th>Familia</th><th>GBT Supervisado</th><th>PCA/Mahal Benign-Only</th><th>Híbrido GBT+PCA</th></tr>
      ${{zd.held_out_families.map(f=>`<tr><td><code>${{f}}</code></td><td>${{eq.zero_day_family_audit.supervised_behav_gbt[f]}}%</td><td>${{eq.zero_day_family_audit.benign_pca_mahal[f]}}%</td><td><strong>${{eq.zero_day_family_audit.hybrid_gbt_plus_pca[f]}}%</strong></td></tr>`).join('')}}
    </table></div>`;

const cm = bm.conformal.marginal, cd = bm.conformal.mondrian, wp = bm.wipro_onboarding;
document.getElementById('shift').innerHTML = `
  <div class="card"><h3>Conformal Split (95 %, α=0,05) — Política vacíos: <code>ESCALATE_TO_SOC_HITL</code></h3>
    <table><tr><th>Método</th><th>Cobertura y=0 (Benigno)</th><th>Cobertura y=1 (Ataque)</th><th>Vacíos → HITL (%)</th></tr>
      <tr><td>Marginal</td><td>${{(cm.coverage_y0*100).toFixed(2)}}%</td><td>${{(cm.coverage_y1*100).toFixed(2)}}%</td><td>${{cm.empty_set_pct}}%</td></tr>
      <tr><td><strong>Mondrian</strong></td><td><strong>${{(cd.coverage_y0*100).toFixed(2)}}%</strong></td><td>${{(cd.coverage_y1*100).toFixed(2)}}%</td><td>${{cd.empty_set_pct}}%</td></tr>
    </table>
    <p style="margin-top:14px">Onboarding inédito de <strong><code>Wipro_bulb</code> (n=${{wp.unseen_flows}})</strong>: FPR <strong>${{wp.behavioral_gbt_fpr_pct}}%</strong> (GBT conductual) vs <strong>${{wp.port_leaky_gbt_fpr_pct}}%</strong> (con puertos).</p>
  </div>`;

document.getElementById('econ').innerHTML = `
  <div class="card"><h3>Coste defensivo SOC ilustrativo (n=${{ec.assumptions.zeroday_test_rows.toLocaleString()}})</h3>
    <p style="color:var(--muted);font-size:12px">${{ec.disclaimer}}</p>
    <table><tr><th>Política</th><th>FN</th><th>FP</th><th>HITL</th><th>Pérdida total (€)</th></tr>
      ${{Object.values(ec.policies).map(v=>`<tr><td><code>${{v.policy}}</code></td><td>${{v.missed_attacks_fn}}</td><td>${{v.false_blocks_fp}}</td><td>${{v.hitl_reviewed}}</td><td><strong>€${{v.total_loss_eur.toLocaleString()}}</strong></td></tr>`).join('')}}
    </table></div>`;

document.getElementById('devices').innerHTML = `
  <div class="card"><h3>Consistencia por dispositivo IoT benigno — ΔFPR ${{eq.by_benign_device.raw_delta_fpr_pp}} pp <span class="pill fail">${{eq.by_benign_device.raw_verdict}}</span> → ${{eq.by_benign_device.mit_delta_fpr_pp}} pp <span class="pill ${{eq.by_benign_device.mit_verdict==='PASS'?'pass':'warn'}}">${{eq.by_benign_device.mit_verdict}}</span></h3>
    <table><tr><th>Dispositivo</th><th>n cal</th><th>n test</th><th>FPR Global</th><th>FPR Calibrado</th></tr>
      ${{eq.by_benign_device.groups.map(r=>`<tr><td><code>${{r.device}}</code></td><td>${{r.cal_rows}}</td><td>${{r.test_rows}}</td><td>${{r.raw_fpr_pct}}%</td><td><strong>${{r.mit_fpr_pct}}%</strong></td></tr>`).join('')}}
    </table></div>
  <div class="card"><h3>Desglose por protocolo (TCP / UDP / ICMP)</h3>
    <table><tr><th>Protocolo</th><th>n test</th><th>Ataque %</th><th>ROC</th><th>FPR Benigno</th><th>TPR Ataque</th></tr>
      ${{eq.by_protocol.map(r=>`<tr><td><code>${{r.protocol.toUpperCase()}}</code></td><td>${{r.test_rows}}</td><td>${{r.attack_pct}}%</td><td>${{r.roc_auc}}</td><td>${{r.benign_fpr_pct}}%</td><td>${{r.attack_tpr_pct}}%</td></tr>`).join('')}}
    </table></div>`;

document.getElementById('explain').innerHTML = `
  <div class="grid">
    <div class="card"><h3>Top-10 importancia (PCA+Mahal, sin puertos)</h3><table><tr><th>Variable</th><th>Caída ROC</th></tr>${{ex.permutation_ranking.slice(0,10).map(r=>`<tr><td><code>${{r.feature}}</code></td><td>${{r.roc_auc_drop}}</td></tr>`).join('')}}</table></div>
    <div class="card"><h3>Zero-Day capturado: ${{ex.case_study.flow_id}} (<code>${{ex.case_study.attack_type}}</code>)</h3><p>GBT supervisado: <strong>${{(ex.case_study.supervised_gbt_prob*100).toFixed(1)}}%</strong> · PCA/Mahal: <strong>${{(ex.case_study.pca_mahal_prob*100).toFixed(1)}}%</strong></p><table><tr><th>Variable</th><th>Valor</th><th>Desv. benigno</th></tr>${{ex.case_study.deviation_top10.slice(0,8).map(r=>`<tr><td><code>${{r.feature}}</code></td><td>${{r.raw_value}}</td><td>${{r.benign_z>=0?'+':''}}${{r.benign_z}}σ</td></tr>`).join('')}}</table></div>
  </div>`;

document.getElementById('scorer').innerHTML = `
  <div class="card"><h3>Simulador defensivo offline (PCA+Mahalanobis benign-only + IRLS conductual)</h3>
    <div class="grid" id="sliders"></div>
    <div class="card" style="background:#0f172a;margin-top:10px"><div class="label">Riesgo híbrido de anomalía IoT</div><div class="kpi" id="liveOut">—</div><div id="liveAct" style="font-size:13px;color:var(--muted)"></div></div>
  </div>`;
const specs = [
  ['flow_duration',0,60,0.5,0.8],
  ['fwd_pkts_tot',1,40,1,4],
  ['bwd_pkts_tot',0,40,1,2],
  ['flow_syn_flag_count',0,10,1,1],
  ['flow_rst_flag_count',0,10,1,0],
  ['fwd_pkts_payload_avg',0,500,10,45],
];
const sl = document.getElementById('sliders');
specs.forEach(([k,mn,mx,st,df]) => {{ sl.innerHTML += `<div><label style="font-size:12px"><code>${{k}}</code>: <span id="v_${{k}}">${{df}}</span></label><input type="range" id="r_${{k}}" min="${{mn}}" max="${{mx}}" step="${{st}}" value="${{df}}"></div>`; }});
function scoreNow() {{
  const map = Object.fromEntries(s.feature_names.map((n,i)=>[n,s.train_medians[i]]));
  specs.forEach(([k]) => {{ const v = parseFloat(document.getElementById('r_'+k).value); map[k]=v; document.getElementById('v_'+k).textContent=v; }});
  const Z = s.feature_names.map((n,i) => {{
    const xv = map[n], sv = Math.sign(xv)*Math.log1p(Math.abs(xv));
    return Math.max(-s.scaler_zd.clip, Math.min(s.scaler_zd.clip, (sv - s.scaler_zd.median[i]) / s.scaler_zd.scale[i]));
  }});
  let rl = s.irls_zd.intercept;
  for (let i=0;i<Z.length;i++) rl += Z[i]*s.irls_zd.coef[i];
  const pIrls = 1/(1+Math.exp(-Math.max(-35,Math.min(35,rl))));
  const zc = Z.map((v,i)=>v-s.pca.mean[i]);
  const K = s.pca.var.length;
  const proj = new Array(K).fill(0);
  for (let k=0;k<K;k++) for (let i=0;i<zc.length;i++) proj[k] += zc[i]*s.pca.components[i][k];
  let msq = 0, rsq = 0;
  for (let k=0;k<K;k++) msq += (proj[k]*proj[k])/s.pca.var[k];
  for (let i=0;i<zc.length;i++) {{
    let rec = 0; for (let k=0;k<K;k++) rec += proj[k]*s.pca.components[i][k];
    rsq += (zc[i]-rec)*(zc[i]-rec);
  }}
  const pPca = 1/(1+Math.exp(-Math.max(-35,Math.min(35,(Math.log1p(msq+rsq)-s.pca.threshold)*s.pca.slope))));
  const pHyb = Math.max(pIrls, pPca);
  const act = pIrls >= 0.5 ? 'BLOCK_KNOWN_SIGNATURE' : (pPca >= 0.5 ? 'ESCALATE_SOC_HITL (ANOMALY)' : 'ALLOW_NORMAL');
  document.getElementById('liveOut').textContent = (pHyb*100).toFixed(1) + ' %';
  document.getElementById('liveAct').textContent = 'IRLS: ' + (pIrls*100).toFixed(1) + '% · PCA/Mahal: ' + (pPca*100).toFixed(1) + '% · Acción: ' + act;
}}
specs.forEach(([k]) => document.getElementById('r_'+k).oninput = scoreNow);
scoreNow();
</script>
</body>
</html>
"""
    out = docs_dir / "index.html"
    out.write_text(html, encoding="utf-8")
    return out
