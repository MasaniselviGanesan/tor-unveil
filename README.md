TOR-UNVEIL – Correlation-Based Analytical System for Identifying Probable TOR Entry Nodes

TOR-UNVEIL is a lightweight forensic analysis system designed for cyber-investigation teams.
It correlates public TOR relay metadata with lawfully obtained network logs (PCAP/CSV) to identify probable TOR entry nodes behind TOR-based communication.

This system does not break TOR encryption.
Instead, it uses behavioural, statistical, and relay-matching inference techniques to generate probabilistic origin leads.

This project was designed specifically for the Tamil Nadu Police Hackathon.

🚀 Core Features
1. TOR Relay Metadata Collection

Automatically fetches live TOR relays from the Onionoo Directory API

Stores:

IP

ORPort

Fingerprint

Bandwidth

Role (Guard / Middle / Exit)

Country

Last Seen

2. PCAP / CSV Log Ingestion

Supports:

.pcap

.pcapng

.csv (network logs or TOR relay exports)

CSV Modes:

Real network CSV detection → parse traffic flows

Relay CSV detection → auto-generate synthetic flows for demo purposes

Extracted attributes:

Timestamp

Source IP / Port

Destination IP / Port

Protocol

Packet Length

3. TOR-Like Flow Filtering

Uses port heuristics:

9001, 9002, 9030, 80, 443


(All commonly used for TOR ORPort/TLS.)

4. Correlation Engine

Matches flows ↔ relay nodes using:

Direct (IP, ORPort) match

Fallback: IP-only match

Traffic behaviour scoring

Bandwidth scoring

Packet statistics

Outputs:

Flow count per relay

Total bytes

Avg packet size

Weighted score (0–100)

Confidence score (0–100)

5. Streamlit Dashboard

Pages included:

Overview

TOR Network Viewer

PCAP/CSV Analysis

Correlation Results

Forensic Report Export (HTML)

Clean, modern UI for quick demo or police briefing.

6. Forensic Report Generator

Exports a structured HTML forensic report with:

Correlated nodes

IP & ORPort

Country

Flow statistics

Confidence score

Case ID

Methodology

Report can be printed to PDF via browser.

🏗 Project Structure
tor-unveil/
│
├── app.py
├── config.py
├── models.py
├── tor_data.py
├── pcap_parser.py
├── correlator.py
├── reporter.py
├── requirements.txt
└── README.md

🔧 Installation
1. Create Virtual Environment
python -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate

2. Install Required Packages
pip install -r requirements.txt

3. Ensure tshark Installed (for PCAP parsing)

Windows: install Wireshark → includes tshark

Linux:

sudo apt install tshark

▶️ Run the Application
streamlit run app.py


Open browser at:

http://localhost:8501

📦 How to Demo  

Fetch TOR relays (TOR Network page)

Upload CSV/PCAP (PCAP Analysis page)

Extract flows → view stats

Run correlation

See ranked entry nodes

Export forensic HTML/PDF report

⚠️ Ethical & Legal Considerations

This tool must be used:

Only on lawfully captured traffic

Only by authorised investigators

Only to generate lead-level probabilistic attribution

Never for mass surveillance

It does not deanonymize TOR or break encryption.