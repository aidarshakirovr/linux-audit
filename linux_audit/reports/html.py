from __future__ import annotations

import html
import json
from pathlib import Path

from linux_audit.safeio import write_private

from linux_audit.models import Report


def _esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def json_for_script(obj) -> str:
    """JSON, безопасный для вставки в <script>: не даёт закрыть тег и не ломает строку."""
    text = json.dumps(obj, ensure_ascii=False)
    return (
        text.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )



def render_html(report: Report, path: str | None = None) -> str:
    rows = []
    for item in report.results:
        rows.append(
            {
                "id": item.id,
                "title": item.title,
                "category": item.category,
                "cis": item.cis,
                "cis_title": item.cis_title,
                "severity": item.severity,
                "status": item.status,
                "found": item.found,
                "remediation": item.remediation,
                "mitre": ", ".join(item.mitre),
                "mitre_names": ", ".join(item.mitre_names),
                "rationale": item.rationale,
            }
        )
    payload = json_for_script(rows)
    counts = report.counts
    score = report.score
    # SVG ring
    r = 54
    circ = 2 * 3.1415926535 * r
    dash = circ * (score / 100.0)
    if score >= 85:
        grade = "хорошо"
        tone = "good"
    elif score >= 60:
        grade = "средне"
        tone = "mid"
    else:
        grade = "слабо"
        tone = "bad"
    notes = "".join(f"<p class='note'>{_esc(n)}</p>" for n in report.notes)
    page = f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Linux Audit — {_esc(report.hostname)} — {score}/100</title>
<style>
:root {{
  --bg: #f6f1e8;
  --paper: #fffaf3;
  --ink: #241c14;
  --muted: #6d6258;
  --line: #e4d8c8;
  --pass: #2f7d4a;
  --pass-bg: #e4f3e8;
  --fail: #b42318;
  --fail-bg: #fdecea;
  --warn: #9a6700;
  --warn-bg: #fff3d6;
  --skip: #6b6570;
  --skip-bg: #eeebe8;
  --crit: #8a1530;
  --high: #b42318;
  --med: #9a6700;
  --low: #3b6d8c;
  --accent: #8c3b1e;
  --shadow: 0 10px 30px rgba(36, 28, 20, .07);
}}
@media (prefers-color-scheme: dark) {{
  :root {{
    --bg: #1a1612;
    --paper: #231e19;
    --ink: #f3ece3;
    --muted: #b3a89c;
    --line: #3a322b;
    --pass-bg: #16351f;
    --fail-bg: #3a1a16;
    --warn-bg: #3a2d12;
    --skip-bg: #2a2623;
    --shadow: 0 10px 30px rgba(0,0,0,.35);
  }}
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  font: 15px/1.5 "Iowan Old Style", "Palatino Linotype", Palatino, "Book Antiqua", Georgia, serif;
  background: var(--bg);
  color: var(--ink);
}}
header {{
  max-width: 1120px;
  margin: 0 auto;
  padding: 32px 24px 12px;
}}
h1 {{ font-size: 28px; font-weight: 600; margin: 0 0 4px; letter-spacing: -.02em; }}
.sub {{ color: var(--muted); margin: 0; }}
.hero {{
  max-width: 1120px;
  margin: 0 auto 20px;
  padding: 0 24px;
  display: grid;
  grid-template-columns: 180px 1fr;
  gap: 24px;
  align-items: center;
}}
.card {{
  background: var(--paper);
  border: 1px solid var(--line);
  border-radius: 16px;
  box-shadow: var(--shadow);
  padding: 20px;
}}
.ring {{ width: 140px; height: 140px; margin: 0 auto; position: relative; }}
.ring svg {{ transform: rotate(-90deg); }}
.ring .track {{ fill: none; stroke: var(--line); stroke-width: 10; }}
.ring .val.good {{ stroke: var(--pass); }}
.ring .val.mid {{ stroke: var(--warn); }}
.ring .val.bad {{ stroke: var(--fail); }}
.ring .val {{ fill: none; stroke-width: 10; stroke-linecap: round; }}
.ring .score {{
  position: absolute; inset: 0; display: flex; flex-direction: column;
  align-items: center; justify-content: center; font-family: ui-sans-serif, system-ui, sans-serif;
}}
.ring .score b {{ font-size: 32px; line-height: 1; }}
.ring .score span {{ color: var(--muted); font-size: 13px; }}
.kpis {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; }}
.kpi {{ padding: 12px; border-radius: 12px; background: var(--bg); }}
.kpi b {{ display: block; font-size: 22px; font-family: ui-sans-serif, system-ui, sans-serif; }}
.kpi.pass b {{ color: var(--pass); }}
.kpi.fail b {{ color: var(--fail); }}
.kpi.warn b {{ color: var(--warn); }}
.kpi.skip b {{ color: var(--skip); }}
.note {{ color: var(--muted); font-size: 13px; margin: 8px 0 0; }}
.toolbar {{
  max-width: 1120px;
  margin: 0 auto 16px;
  padding: 0 24px;
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  position: sticky;
  top: 0;
  z-index: 5;
  background: color-mix(in srgb, var(--bg) 92%, transparent);
  backdrop-filter: blur(8px);
  padding-top: 10px;
  padding-bottom: 10px;
}}
input[type=search] {{
  flex: 1 1 220px;
  min-width: 180px;
  border: 1px solid var(--line);
  background: var(--paper);
  color: var(--ink);
  border-radius: 10px;
  padding: 8px 12px;
  font: inherit;
}}
select, button {{
  border: 1px solid var(--line);
  background: var(--paper);
  color: var(--ink);
  border-radius: 999px;
  padding: 8px 12px;
  font: 13px/1.2 ui-sans-serif, system-ui, sans-serif;
  cursor: pointer;
}}
button.active {{ background: var(--ink); color: var(--paper); }}
main {{ max-width: 1120px; margin: 0 auto 48px; padding: 0 24px; }}
table {{ width: 100%; border-collapse: collapse; background: var(--paper); border-radius: 16px; overflow: hidden; border: 1px solid var(--line); }}
th, td {{ text-align: left; padding: 10px 12px; vertical-align: top; border-bottom: 1px solid var(--line); font-family: ui-sans-serif, system-ui, sans-serif; font-size: 13px; }}
th {{ font-size: 12px; letter-spacing: .04em; text-transform: uppercase; color: var(--muted); background: color-mix(in srgb, var(--paper) 70%, var(--bg)); }}
tr.hide {{ display: none; }}
tr:hover td {{ background: color-mix(in srgb, var(--bg) 60%, var(--paper)); }}
.pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; letter-spacing: .03em; }}
.st-PASS {{ background: var(--pass-bg); color: var(--pass); }}
.st-FAIL {{ background: var(--fail-bg); color: var(--fail); }}
.st-WARN {{ background: var(--warn-bg); color: var(--warn); }}
.st-SKIP {{ background: var(--skip-bg); color: var(--skip); }}
.sv-critical {{ color: var(--crit); font-weight: 700; }}
.sv-high {{ color: var(--high); font-weight: 600; }}
.sv-medium {{ color: var(--med); }}
.sv-low {{ color: var(--low); }}
.id {{ font-variant-numeric: tabular-nums; font-weight: 650; white-space: nowrap; }}
details {{ margin-top: 4px; color: var(--muted); }}
details[open] {{ color: var(--ink); }}
.muted {{ color: var(--muted); }}
.meta {{ font-size: 12px; color: var(--muted); margin-top: 4px; }}
.empty {{ padding: 32px; text-align: center; color: var(--muted); }}
footer {{ max-width: 1120px; margin: 0 auto; padding: 0 24px 40px; color: var(--muted); font-size: 12px; }}
@media (max-width: 800px) {{
  .hero {{ grid-template-columns: 1fr; }}
  .kpis {{ grid-template-columns: repeat(2, 1fr); }}
  th:nth-child(5), td:nth-child(5) {{ display: none; }}
}}
</style>
</head>
<body>
<header>
  <h1>Аудит безопасности Linux</h1>
  <p class="sub">{_esc(report.hostname)} · {_esc(report.generated_at)} · корень {_esc(report.root)} · linux-audit v{_esc(report.version)}</p>
</header>
<section class="hero">
  <div class="card">
    <div class="ring">
      <svg width="140" height="140" viewBox="0 0 140 140" aria-hidden="true">
        <circle class="track" cx="70" cy="70" r="{r}"></circle>
        <circle class="val {tone}" cx="70" cy="70" r="{r}" stroke-dasharray="{dash:.2f} {circ:.2f}"></circle>
      </svg>
      <div class="score"><b>{score}</b><span>{_esc(grade)}</span></div>
    </div>
  </div>
  <div class="card">
    <div class="kpis">
      <div class="kpi pass"><b>{counts.get("PASS", 0)}</b>PASS</div>
      <div class="kpi fail"><b>{counts.get("FAIL", 0)}</b>FAIL</div>
      <div class="kpi warn"><b>{counts.get("WARN", 0)}</b>WARN</div>
      <div class="kpi skip"><b>{counts.get("SKIP", 0)}</b>SKIP</div>
    </div>
    {notes}
    <p class="note">Оценка 0–100 по весам severity: critical 10, high 6, medium 3, low 1. WARN даёт половину веса, SKIP не входит в знаменатель. CIS Ubuntu Linux 22.04 LTS Benchmark v2.0.0 (нумерация близка в 24.04 LTS v1.0.0).</p>
  </div>
</section>
<div class="toolbar">
  <input type="search" id="q" placeholder="Поиск по id, названию, CIS, MITRE, найденному…" autocomplete="off">
  <button data-filter="status" data-value="" class="active">все статусы</button>
  <button data-filter="status" data-value="FAIL">FAIL</button>
  <button data-filter="status" data-value="WARN">WARN</button>
  <button data-filter="status" data-value="PASS">PASS</button>
  <button data-filter="status" data-value="SKIP">SKIP</button>
  <select id="sev">
    <option value="">любая серьёзность</option>
    <option value="critical">critical</option>
    <option value="high">high</option>
    <option value="medium">medium</option>
    <option value="low">low</option>
  </select>
  <select id="cat">
    <option value="">все категории</option>
  </select>
</div>
<main>
  <table>
    <thead>
      <tr>
        <th>ID</th>
        <th>Статус</th>
        <th>Проверка</th>
        <th>CIS</th>
        <th>ATT&amp;CK</th>
        <th>Найдено / как исправить</th>
      </tr>
    </thead>
    <tbody id="rows"></tbody>
  </table>
  <p class="empty hide" id="empty">Нет строк, подходящих под фильтр.</p>
</main>
<footer>Отчёт сформирован утилитой linux-audit. Страница полностью офлайн, данные встроены в HTML.</footer>
<script>
const DATA = {payload};
const tbody = document.getElementById('rows');
const empty = document.getElementById('empty');
const q = document.getElementById('q');
const sev = document.getElementById('sev');
const cat = document.getElementById('cat');
const cats = [...new Set(DATA.map(x => x.category))].sort();
cats.forEach(c => {{
  const o = document.createElement('option');
  o.value = c; o.textContent = c; cat.appendChild(o);
}});
let statusFilter = '';
document.querySelectorAll('button[data-filter="status"]').forEach(btn => {{
  btn.addEventListener('click', () => {{
    document.querySelectorAll('button[data-filter="status"]').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    statusFilter = btn.dataset.value;
    draw();
  }});
}});
q.addEventListener('input', draw);
sev.addEventListener('change', draw);
cat.addEventListener('change', draw);

function esc(s) {{
  return String(s ?? '').replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
}}
function draw() {{
  const query = q.value.trim().toLowerCase();
  const wantSev = sev.value;
  const wantCat = cat.value;
  tbody.innerHTML = '';
  let shown = 0;
  DATA.forEach(item => {{
    if (statusFilter && item.status !== statusFilter) return;
    if (wantSev && item.severity !== wantSev) return;
    if (wantCat && item.category !== wantCat) return;
    const blob = [item.id, item.title, item.category, item.cis, item.cis_title, item.mitre, item.mitre_names, item.found, item.remediation, item.rationale].join(' ').toLowerCase();
    if (query && !blob.includes(query)) return;
    shown++;
    const tr = document.createElement('tr');
    const rem = item.status === 'FAIL' || item.status === 'WARN' ? `<div><b>Исправить:</b> ${{esc(item.remediation)}}</div>` : '';
    const rat = item.rationale ? `<div class="meta">${{esc(item.rationale)}}</div>` : '';
    tr.innerHTML = `
      <td class="id">${{esc(item.id)}}<div class="meta">${{esc(item.category)}}</div></td>
      <td><span class="pill st-${{esc(item.status)}}">${{esc(item.status)}}</span><div class="meta sv-${{esc(item.severity)}}">${{esc(item.severity)}}</div></td>
      <td>${{esc(item.title)}}</td>
      <td>${{esc(item.cis)}}<div class="meta">${{esc(item.cis_title)}}</div></td>
      <td>${{esc(item.mitre) || '—'}}<div class="meta">${{esc(item.mitre_names)}}</div></td>
      <td>${{esc(item.found)}}${{rem}}${{rat}}</td>`;
    tbody.appendChild(tr);
  }});
  empty.classList.toggle('hide', shown !== 0);
}}
draw();
</script>
</body>
</html>
"""
    # hide class used in empty
    page = page.replace(".empty.hide", ".hide")
    # I used class 'hide' - need a CSS rule
    if ".hide {" not in page:
        page = page.replace(".empty {", ".hide { display: none; }\n.empty {")
    if path:
        write_private(path, page)
    return page
