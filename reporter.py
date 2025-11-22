# reporter.py

from datetime import datetime
from typing import List

from models import CorrelationResult


def generate_html_report(
    results: List[CorrelationResult],
    case_id: str | None = None
) -> str:
    """
    Generate a simple HTML forensic-style report from correlation results.

    You can let Streamlit offer this as a downloadable file.
    """
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    case_id = case_id or "DEMO-CASE"

    if not results:
        body = "<p>No TOR-correlated relays were identified in the provided logs.</p>"
    else:
        rows = []
        for r in results:
            rows.append(f"""
            <tr>
              <td>{r.relay.nickname}</td>
              <td>{r.relay.ip}:{r.relay.or_port}</td>
              <td>{r.relay.role}</td>
              <td>{r.relay.country or "-"}</td>
              <td>{r.flow_count}</td>
              <td>{r.total_bytes}</td>
              <td>{r.avg_packet_size:.1f}</td>
              <td>{r.score:.2f}</td>
              <td>{r.confidence:.2f}%</td>
            </tr>
            """)
        rows_html = "\n".join(rows)
        body = f"""
        <p>Number of correlated relays: {len(results)}</p>
        <table border="1" cellspacing="0" cellpadding="4">
          <thead>
            <tr>
              <th>Relay Nickname</th>
              <th>IP:Port</th>
              <th>Role</th>
              <th>Country</th>
              <th>Flow Count</th>
              <th>Total Bytes</th>
              <th>Avg Packet Size</th>
              <th>Score</th>
              <th>Confidence</th>
            </tr>
          </thead>
          <tbody>
            {rows_html}
          </tbody>
        </table>
        """

    html = f"""
    <!DOCTYPE html>
    <html>
    <head>
      <meta charset="utf-8" />
      <title>TOR-UNVEIL Forensic Report - {case_id}</title>
    </head>
    <body>
      <h1>TOR-UNVEIL Forensic Report</h1>
      <p><strong>Case ID:</strong> {case_id}</p>
      <p><strong>Generated at:</strong> {now}</p>

      <h2>Summary</h2>
      <p>
        This report summarises the correlation between lawfully obtained network
        logs (PCAP) and publicly available TOR relay metadata. The output is
        probabilistic and should be interpreted as an investigative lead only,
        not as definitive attribution.
      </p>

      <h2>Correlation Results</h2>
      {body}

      <h2>Methodology (Prototype)</h2>
      <p>
        The system identifies flows that match known TOR relays by IP and ORPort
        and computes heuristic scores based on flow count, traffic volume, and
        relay capacity. A full deployment can additionally incorporate
        cross-vantage timing analysis and exit-side observation to refine
        confidence scores.
      </p>
    </body>
    </html>
    """
    return html
