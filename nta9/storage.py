"""Private per-session SQLite database, exports and offline HTML dashboard."""
import csv
import hashlib
import html
import json
from pathlib import Path
import sqlite3
import tempfile
from . import __version__
from .core import PACKET_FIELDS, Detector

ALERT_FIELDS = ("timestamp_utc", "rule", "severity", "src", "dst", "detail")
FLOW_FIELDS = ("src", "dst", "protocol", "sport", "dport", "packets", "bytes", "first_seen", "last_seen")


class Session:
    def __init__(self, out, config, mode):
        parent = Path(out)
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.folder = Path(tempfile.mkdtemp(prefix="nta9-", dir=parent))
        self.mode = mode
        self.config = config
        self.detector = Detector(config)
        database = self.folder / "session.sqlite3"
        self.db = sqlite3.connect(database)
        database.chmod(0o600)
        self.db.executescript("""
            CREATE TABLE packets (timestamp_utc TEXT, src TEXT, dst TEXT, protocol TEXT,
                sport INTEGER, dport INTEGER, size INTEGER, flags INTEGER, application TEXT, dns_rcode INTEGER,
                service_hint TEXT, source_port_class TEXT, destination_port_class TEXT, review_ports TEXT);
            CREATE TABLE alerts (timestamp_utc TEXT, rule TEXT, severity TEXT, src TEXT, dst TEXT, detail TEXT);
            CREATE TABLE flows (src TEXT, dst TEXT, protocol TEXT, sport INTEGER, dport INTEGER,
                packets INTEGER, bytes INTEGER, first_seen TEXT, last_seen TEXT,
                PRIMARY KEY (src,dst,protocol,sport,dport));
        """)
        self.count = 0

    def add(self, packet):
        self.db.execute("INSERT INTO packets VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", packet.row())
        if packet.src and packet.dst:
            self.db.execute("""
                INSERT INTO flows VALUES (?,?,?,?,?,1,?,?,?)
                ON CONFLICT(src,dst,protocol,sport,dport) DO UPDATE SET
                packets=packets+1, bytes=bytes+excluded.bytes,
                first_seen=min(first_seen, excluded.first_seen), last_seen=max(last_seen, excluded.last_seen)
            """, (packet.src, packet.dst, packet.protocol, -1 if packet.sport is None else packet.sport,
                  -1 if packet.dport is None else packet.dport, packet.size, packet.utc, packet.utc))
        for alert in self.detector.observe(packet):
            self.db.execute("INSERT INTO alerts VALUES (?,?,?,?,?,?)", alert.row())
        self.count += 1
        if self.count % 500 == 0:
            self.db.commit()

    def _query(self, query):
        return self.db.execute(query)

    def _csv(self, filename, fields, query):
        with (self.folder / filename).open("w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(fields)
            writer.writerows(self._query(query))

    def finish(self, status="completed"):
        self.db.commit()
        packets, size, first, last = self._query(
            "SELECT count(*), coalesce(sum(size),0), min(timestamp_utc), max(timestamp_utc) FROM packets").fetchone()
        protocols = dict(self._query("SELECT protocol,count(*) FROM packets GROUP BY protocol ORDER BY count(*) DESC,protocol"))
        top_sources = list(self._query("SELECT src,count(*) FROM packets WHERE src<>'' GROUP BY src ORDER BY count(*) DESC,src LIMIT 10"))
        alert_counts = dict(self._query("SELECT rule,count(*) FROM alerts GROUP BY rule ORDER BY count(*) DESC,rule"))
        top_flows = list(self._query("SELECT src,dst,protocol,sport,dport,packets,bytes FROM flows ORDER BY bytes DESC,src,dst,protocol,sport,dport LIMIT 20"))
        recent = list(self._query("SELECT timestamp_utc,rule,severity,src,dst,detail FROM alerts ORDER BY rowid DESC LIMIT 50"))
        duration = None
        if first and last:
            from datetime import datetime
            duration = (datetime.fromisoformat(last) - datetime.fromisoformat(first)).total_seconds()
        summary = dict(version=__version__, mode=self.mode, status=status, total_packets=packets,
                       total_captured_bytes=size, first_seen=first, last_seen=last,
                       duration_seconds=duration, packets_per_second=round(packets/duration, 2) if duration else None,
                       protocol_counts=protocols, top_sources=top_sources, total_alerts=sum(alert_counts.values()),
                       alert_counts=alert_counts, port_review_packets=self._query("SELECT count(*) FROM packets WHERE review_ports<>''").fetchone()[0],
                       total_directional_flows=self._query("SELECT count(*) FROM flows").fetchone()[0],
                       detector_state_evictions=self.detector.evictions, thresholds=vars(self.config))
        self._csv("packets.csv", PACKET_FIELDS, "SELECT * FROM packets ORDER BY rowid")
        self._csv("alerts.csv", ALERT_FIELDS, "SELECT * FROM alerts ORDER BY rowid")
        self._csv("flows.csv", FLOW_FIELDS, "SELECT * FROM flows ORDER BY bytes DESC,src,dst,protocol,sport,dport")
        self.db.close()
        (self.folder / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        (self.folder / "dashboard.html").write_text(dashboard(summary, top_flows, recent), encoding="utf-8")
        files = ["session.sqlite3", "packets.csv", "alerts.csv", "flows.csv", "summary.json", "dashboard.html"]
        with (self.folder / "checksums.sha256").open("w", encoding="utf-8") as f:
            for name in files:
                with (self.folder / name).open("rb") as source:
                    digest = hashlib.file_digest(source, "sha256").hexdigest()
                f.write(f"{digest}  {name}\n")
        # Private files remain private even if copied independently from the session directory.
        for name in (*files, "checksums.sha256"):
            (self.folder / name).chmod(0o600)
        return summary


def dashboard(s, flows, recent):
    esc = lambda value: html.escape(str(value if value is not None else "—"), quote=True)
    def table(headers, rows):
        return "<div class='scroll'><table><thead><tr>" + "".join(f"<th>{esc(h)}</th>" for h in headers) + "</tr></thead><tbody>" + (
            "".join("<tr>" + "".join(f"<td>{esc(v)}</td>" for v in row) + "</tr>" for row in rows) or
            f"<tr><td colspan='{len(headers)}'>No records</td></tr>") + "</tbody></table></div>"
    def bars(mapping):
        maximum = max(mapping.values(), default=1)
        return "".join(f"<div class='barrow'><span>{esc(k)}</span><progress max='{maximum}' value='{v}'></progress><b>{v}</b></div>" for k,v in mapping.items()) or "<p>No records</p>"
    metrics = [("Packets", s["total_packets"]), ("Captured bytes", s["total_captured_bytes"]),
               ("Directional flows", s["total_directional_flows"]), ("Alerts", s["total_alerts"])]
    cards = "".join(f"<div class='metric'><small>{esc(label)}</small><strong>{value:,}</strong></div>" for label,value in metrics)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Network Traffic Analyzer {esc(__version__)}</title><style>
*{{box-sizing:border-box}}body{{background:#0a131d;color:#daf1f5;font:15px system-ui,sans-serif;margin:0}}
main{{max-width:1280px;margin:auto;padding:32px 22px}}h1{{margin:0;font-size:clamp(24px,4vw,40px)}}h2{{font-size:19px;margin-top:0}}
.sub{{color:#9bb8c4;line-height:1.65}}.metrics,.panels{{display:grid;gap:14px;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));margin:22px 0}}
.metric,section{{background:#122330;border:1px solid #254350;border-radius:14px;padding:20px}}.metric small{{color:#a5c2ce;display:block}}
.metric strong{{font-size:32px;display:block;margin-top:10px;color:#67e8cc}}.barrow{{display:grid;grid-template-columns:140px 1fr 45px;align-items:center;gap:10px;margin:12px 0}}
progress{{accent-color:#41cebd;width:100%;height:13px}}section{{margin-bottom:16px}}.scroll{{overflow:auto}}table{{border-collapse:collapse;width:100%;font-size:13px}}
th,td{{text-align:left;padding:12px 10px;border-bottom:1px solid #294552;white-space:nowrap}}th{{color:#83dfcd}}footer{{color:#a5c2ce;font-size:13px;line-height:1.5}}
</style></head><body><main><h1>Network Traffic Analyzer <span style="color:#67e8cc">{esc(__version__)}</span></h1>
<p class="sub">Session: {esc(s["mode"])} · {esc(s["status"])} | {esc(s["first_seen"])} — {esc(s["last_seen"])}</p>
<div class="metrics">{cards}</div><div class="panels"><section><h2>Protocol distribution</h2>{bars(s["protocol_counts"])}</section>
<section><h2>Alert categories</h2>{bars(s["alert_counts"])}</section></div>
<section><h2>Top sources by packet count</h2>{table(["Source","Packets"], s["top_sources"])}</section>
<section><h2>Top directional flows by bytes</h2>{table(["Source","Destination","Protocol","Src port","Dst port","Packets","Bytes"], flows)}</section>
<section><h2>Latest alerts (up to 50)</h2>{table(ALERT_FIELDS, recent)}</section>
<footer>Metadata only. -1 means no transport port. Demo sessions are synthetic. Alerts are heuristic review leads, not confirmed incidents.
Bounded detector state evictions: {s["detector_state_evictions"]}. The full session is in SQLite and CSV exports. Keep all session outputs private.</footer></main></body></html>"""
