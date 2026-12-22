"""Professional PDF report (ReportLab). All text from scanners/AI is escaped; nothing is executed or rendered as markup."""
import io, json, textwrap, time
from xml.sax.saxutils import escape as E
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, PageBreak, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle
from .db import db
from .findings import SEV, STATUS_LABEL
from .profiles import PROFILES

INK, ACCENT, MUTED, LINE = colors.HexColor("#14171b"), colors.HexColor("#2f9e7a"), colors.HexColor("#6b737c"), colors.HexColor("#d9dde1")
SEVC = {"critical": colors.HexColor("#c0392b"), "high": colors.HexColor("#e0702a"), "medium": colors.HexColor("#c99a12"), "low": colors.HexColor("#7a8088"), "info": colors.HexColor("#a9aeb4")}


def T(s):
    return str(s if s is not None else "").encode("latin-1", "replace").decode("latin-1")


def P(s, st): return Paragraph(E(T(s)).replace("\n", "<br/>"), st)


def load(scan_id):
    with db() as c:
        s = c.execute("SELECT s.*, p.name pname, p.target, p.kind, p.description pdesc FROM scans s JOIN projects p ON p.id=s.project_id WHERE s.id=?", (scan_id,)).fetchone()
        if not s: return None
        fs = [dict(r) for r in c.execute(
            "SELECT f.*, COALESCE(fs.status,'open') status, fs.first_detected, fs.last_detected, COALESCE(fs.reappeared,0) reappeared FROM findings f JOIN scans sc ON sc.id=f.scan_id "
            "LEFT JOIN finding_state fs ON fs.project_id=sc.project_id AND fs.fp=f.fp WHERE f.scan_id=? "
            "ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, f.priority DESC, f.id", (scan_id,))]
    return dict(s), fs


def auth_text(a):
    if not a: return "Recorded before authorization tracking (legacy scan)"
    m = a.get("method")
    if m == "manual":
        f = lambda t: time.strftime("%Y-%m-%d", time.gmtime(t))
        who = a.get("person", "") + (f", {a['organization']}" if a.get("organization") else "")
        return f"Manual authorization #{a.get('id')} for {a.get('domain')}{' and subdomains' if a.get('include_subdomains') else ''}, granted by {who}; valid {f(a['starts_at'])} to {f(a['expires_at'])}"
    return {"dns-txt": "Domain ownership verified (DNS TXT record)", "http-file": "Domain ownership verified (HTTP file)", "lab-allowlist": "Local lab target (pre-approved)"}.get(m, str(m))


def risk_label(score, counts):
    if score is None: return "Not rated"
    if counts.get("critical"): return "Critical"
    if counts.get("high") or score < 50: return "High"
    if counts.get("medium") or score < 80: return "Moderate"
    return "Low"


def build_pdf(scan_id):
    d = load(scan_id)
    if d is None: return None
    s, fs = d
    ss = getSampleStyleSheet()
    N = ParagraphStyle("n", parent=ss["Normal"], fontName="Helvetica", fontSize=9.5, leading=13.5, textColor=INK)
    SM = ParagraphStyle("sm", parent=N, fontSize=8.5, leading=11.5, textColor=MUTED)
    H1 = ParagraphStyle("h1", parent=N, fontName="Helvetica-Bold", fontSize=16, leading=20, spaceBefore=6, spaceAfter=8)
    H2 = ParagraphStyle("h2", parent=N, fontName="Helvetica-Bold", fontSize=11, leading=14, spaceBefore=10, spaceAfter=4, textColor=ACCENT)
    H3 = ParagraphStyle("h3", parent=N, fontName="Helvetica-Bold", fontSize=10.5, leading=14, spaceBefore=2)
    CODE = ParagraphStyle("c", fontName="Courier", fontSize=7.5, leading=9.5, backColor=colors.HexColor("#f2f4f5"), borderPadding=4, textColor=INK)
    counts = {x: sum(1 for f in fs if f["severity"] == x and f["status"] == "open") for x in SEV}
    open_n = sum(counts.values()); score = s["score"]; rl = risk_label(score, counts)
    snap = json.loads(s.get("scope") or "{}"); tools = json.loads(s.get("tools") or "{}"); prof = PROFILES.get(s.get("profile") or "", None)
    disc = json.loads(s.get("discovery") or "{}"); notes = disc.get("notes", {})
    when = time.strftime("%d %B %Y, %H:%M UTC", time.gmtime(s["started"]))
    el = []

    # ---- cover ----
    el += [Spacer(1, 40 * mm), Paragraph('<font color="#2f9e7a" size="26"><b>Vuln</b></font><font size="26"><b>Sense</b></font>', N), Spacer(1, 6),
           Paragraph("Security Assessment Report", ParagraphStyle("t", parent=H1, fontSize=22, leading=26)), Spacer(1, 14),
           P(s["pname"], ParagraphStyle("pn", parent=H3, fontSize=14, leading=18)), P(s["target"], SM), Spacer(1, 22)]
    meta = [["Assessment date", when], ["Scan profile", prof["label"] if prof else (s.get("profile") or "Legacy scan")], ["Scan ID", f"#{s['id']}"], ["Scan status", s["status"].title()],
            ["Overall risk", rl], ["Security score", f"{score if score is not None else 'n/a'} / 100"], ["Open findings", str(open_n)]]
    t = Table([[P(a, SM), P(b, N)] for a, b in meta], colWidths=[40 * mm, 110 * mm]); t.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), .4, LINE), ("VALIGN", (0, 0), (-1, -1), "MIDDLE")]))
    el += [t, Spacer(1, 30), P("Confidential. Prepared for the project owner. This report reflects automated testing at a point in time and does not guarantee the absence of other vulnerabilities.", SM), PageBreak()]

    # ---- executive summary ----
    el.append(Paragraph("1. Executive summary", H1))
    sev_txt = ", ".join(f"{counts[x]} {x}" for x in SEV[:4] if counts[x]) or "no critical, high, medium or low"
    el.append(P(f"VulnSense assessed {s['target']} on {when} using the {prof['label'] if prof else 'legacy'} profile. The assessment reported {open_n} open finding(s): {sev_txt}"
                f"{' (plus ' + str(counts['info']) + ' informational)' if counts['info'] and open_n != counts['info'] else ''}. The overall risk rating is {rl.upper()} with a security score of {score if score is not None else 'n/a'}/100.", N))
    el.append(Spacer(1, 6))
    meaning = {"Critical": "At least one critical issue needs immediate attention; treat it as urgent.", "High": "Serious weaknesses were found that should be fixed soon, starting with the highest priority items below.",
               "Moderate": "No severe issues were reported, but several weaknesses should be scheduled for remediation.", "Low": "Few or minor issues were reported. Maintain current practices and re-test after changes.", "Not rated": "The scan did not complete, so no rating is given."}[rl]
    el.append(P(meaning + " Scores are a simple weighted count of open findings (critical 15, high 8, medium 3, low 1) and are a guide, not a guarantee.", N))
    top = [f for f in sorted([f for f in fs if f["status"] == "open" and f["severity"] != "info"], key=lambda f: -f["priority"])][:5]
    if top:
        el.append(Paragraph("Top priorities", H2))
        tb = Table([["#", "Severity", "Finding", "Priority"]] + [[str(i + 1), f["severity"].upper(), P(f["title"][:110], SM), f"{f['priority']:.0f}"] for i, f in enumerate(top)], colWidths=[8 * mm, 22 * mm, 108 * mm, 18 * mm])
        tb.setStyle(TableStyle([("FONTSIZE", (0, 0), (-1, -1), 8.5), ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("LINEBELOW", (0, 0), (-1, -1), .4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP")] +
                               [("TEXTCOLOR", (1, i + 1), (1, i + 1), SEVC[f["severity"]]) for i, f in enumerate(top)]))
        el.append(tb)
    # severity chart
    dr = Drawing(170 * mm, 38 * mm); mx = max([counts[x] for x in SEV] + [1])
    for i, x in enumerate(SEV):
        y = 32 * mm - i * 7 * mm; dr.add(String(0, y, x.title(), fontSize=8, fillColor=INK)); w = (counts[x] / mx) * 110 * mm
        dr.add(Rect(22 * mm, y - 1, max(w, .5), 4.5 * mm, fillColor=SEVC[x], strokeColor=None)); dr.add(String(22 * mm + w + 3, y, str(counts[x]), fontSize=8, fillColor=INK))
    el += [Paragraph("Severity breakdown (open findings)", H2), dr]

    # ---- scope & methodology ----
    el += [PageBreak(), Paragraph("2. Scope, methodology and limitations", H1), Paragraph("Verified scope", H2)]
    rows = [["Target", s["target"]], ["Scope hosts", ", ".join(snap.get("hosts") or []) or "n/a"], ["Subdomains included", "Yes" if snap.get("include_subdomains") else "No"],
            ["Network addresses assessed", ", ".join(snap.get("network_ips") or []) or "None"], ["Source code analysed", "Yes" if snap.get("has_source") else "No"],
            ["Authentication used", "Yes (credentials not stored)" if json.loads(s.get("options") or "{}").get("authenticated") else "No"],
            ["Active testing", "Enabled" if json.loads(s.get("options") or "{}").get("allow_active") else "Not enabled"],
            ["Target type", "Local lab target" if snap.get("lab") else "Authorised external target"], ["Authorization", auth_text(snap.get("authorization"))]]
    t = Table([[P(a, SM), P(b, N)] for a, b in rows], colWidths=[45 * mm, 105 * mm]); t.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), .4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP")])); el.append(t)
    if prof:
        el.append(Paragraph(f"What the {prof['label']} tests", H2)); el += [P("- " + x, N) for x in prof["tests"]]
        el.append(Paragraph("What it does not cover", H2)); el += [P("- " + x, N) for x in prof["not_covered"]]
    el.append(Paragraph("Tool execution", H2))
    tt = Table([["Step", "Result", "Detail"]] + [[k, P(v, SM), P(notes.get(k, ""), SM)] for k, v in tools.items()], colWidths=[28 * mm, 55 * mm, 67 * mm])
    tt.setStyle(TableStyle([("FONTSIZE", (0, 0), (-1, -1), 8.5), ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("LINEBELOW", (0, 0), (-1, -1), .4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP")])); el.append(tt)
    if disc.get("urls"): el.append(P(f"Pages discovered by the crawler: {len(disc['urls'])}.", SM))

    # ---- findings overview ----
    el += [PageBreak(), Paragraph("3. Findings overview", H1)]
    if not fs: el.append(P("No findings were reported by the tools that ran.", N))
    else:
        rows = [["ID", "Severity", "Finding", "Status", "Source"]] + [[f"VS-{f['id']:05d}", f["severity"].upper(), P(f["title"][:100], SM), STATUS_LABEL.get(f["status"], f["status"]), ", ".join(json.loads(f.get("sources") or "[]") or [f["tool"]])[:22]] for f in fs]
        ov = Table(rows, colWidths=[18 * mm, 18 * mm, 78 * mm, 24 * mm, 22 * mm], repeatRows=1)
        ov.setStyle(TableStyle([("FONTSIZE", (0, 0), (-1, -1), 8), ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("LINEBELOW", (0, 0), (-1, -1), .4, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP")] +
                               [("TEXTCOLOR", (1, i + 1), (1, i + 1), SEVC[f["severity"]]) for i, f in enumerate(fs)])); el.append(ov)

    # ---- detailed findings ----
    detailed = [f for f in fs if f["severity"] != "info"]
    el += [PageBreak(), Paragraph("4. Detailed findings", H1)]
    if not detailed: el.append(P("No findings above informational level.", N))
    for f in detailed:
        srcs = ", ".join(json.loads(f.get("sources") or "[]") or [f["tool"]]); aff = f["file"] + (f":{f['line']}" if f["line"] else "")
        first = time.strftime("%Y-%m-%d", time.gmtime(f["first_detected"])) if f.get("first_detected") else "n/a"; last = time.strftime("%Y-%m-%d", time.gmtime(f["last_detected"])) if f.get("last_detected") else "n/a"
        head = Table([[Paragraph(f'<font color="{SEVC[f["severity"]].hexval().replace("0x", "#")}"><b>{f["severity"].upper()}</b></font>', N), P(f"VS-{f['id']:05d}  {f['title'][:140]}", H3)]], colWidths=[22 * mm, 128 * mm])
        head.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, 0), .8, ACCENT), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        meta = P(f"Confidence: {f['confidence']}  |  Source: {srcs}  |  Priority: {f['priority']:.0f}/100  |  Status: {STATUS_LABEL.get(f['status'], f['status'])}{' (reappeared)' if f['reappeared'] else ''}\n"
                 f"CWE: {f['cwe'] or 'n/a'}  |  CVE: {f['cve'] or 'n/a'}  |  First detected: {first}  |  Last detected: {last}\nAffected: {aff or 'n/a'}", SM)
        blk = [head, meta]
        def sec(title, txt):
            if txt and str(txt).strip(): blk.extend([Paragraph(title, H2), P(str(txt)[:1800], N)])
        sec("Description", f["detail"])
        if f["evidence"] or f["snippet"]:
            blk.append(Paragraph("Evidence (scanner output)", H2))
            ev = T((f["evidence"] or "") + ("\n" + f["snippet"] if f["snippet"] else ""))[:1500]
            blk.append(Preformatted("\n".join(l for x in ev.splitlines() for l in (textwrap.wrap(x, 105) or [""])), CODE))
        sec("Business impact", f["impact"]); sec("Recommended remediation", f["remediation"]); sec("How to verify the fix", f["verification"])
        if f.get("ai_json"):
            try:
                a = json.loads(f["ai_json"]); blk.append(Paragraph("AI explanation (Gemini) - generated from the scanner data above; review before acting", H2))
                for t_, k in (("What it is", "what_it_is"), ("Why it matters", "why_it_matters"), ("Conditions for exploitation", "exploitation_conditions"), ("Confidence and limitations", "confidence_and_limitations")):
                    if a.get(k): blk.append(P(f"{t_}: {a[k]}", N))
                fp = a.get("possible_false_positive") or {}; blk.append(P(f"Possible false positive: {fp.get('likelihood', 'unknown')}. {fp.get('reason', '')}", SM))
                for ass in (a.get("evidence") or {}).get("assumptions", [])[:5]: blk.append(P("Assumption: " + ass, SM))
                if a.get("example_fix"): blk += [Paragraph("Example fix", H3), Preformatted("\n".join(l for x in T(a["example_fix"])[:1200].splitlines() for l in (textwrap.wrap(x, 105) or [""])), CODE)]
            except Exception: pass
        blk.append(Spacer(1, 10)); el += [KeepTogether(blk[:2])] + blk[2:]

    # ---- limitations ----
    el += [PageBreak(), Paragraph("5. Limitations and disclaimer", H1)]
    for x in ["This is an automated assessment. It does not discover every vulnerability and a clean report does not prove a system is secure.",
              "Findings marked 'suspected' or with low confidence may be false positives and should be verified by a person before action.",
              "Active testing, authenticated areas, business-logic flaws and access-control weaknesses are covered only where the profile section above says so.",
              "AI explanations are generated from scanner output and may contain mistakes; they are advice, not facts. Scanner-confirmed evidence is listed separately from assumptions.",
              "Network results show what was reachable from the machine running VulnSense at scan time.",
              "VulnSense only detects and recommends; it does not modify the tested systems. Test only systems you own or are authorised to test."]: el.append(P("- " + x, N))

    def deco(cv, doc):
        cv.saveState(); cv.setFont("Helvetica", 7.5); cv.setFillColor(MUTED)
        cv.drawString(18 * mm, 10 * mm, f"VulnSense  |  {T(s['pname'])}  |  Scan #{s['id']}  |  Confidential"); cv.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}"); cv.restoreState()
    buf = io.BytesIO(); SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=18 * mm, title=T(f"VulnSense report: {s['pname']}"), author="VulnSense").build(el, onFirstPage=deco, onLaterPages=deco)
    return buf.getvalue()
