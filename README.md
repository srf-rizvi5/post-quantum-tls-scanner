# PQ-TLS Observatory

A Streamlit interface for the Post-Quantum TLS Adoption Survey. The dashboard visualizes the completed research CSVs; it does **not** repeat the full Tranco / Pakistani-domain scan.

## Features

- Dashboard for home-network and mobile-hotspot results
- Adoption breakdowns by region, sector and hosting provider
- ClientHello size comparison
- Searchable domain-level results with CSV export
- Optional live TLS 1.3 handshake scanner (maximum 10 domains per run)
- Methodology and scope notes

## Run locally

Python 3.10+ is recommended.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

The dashboard only needs Python packages and the CSVs in `data/`. The optional live scanner additionally requires **OpenSSL 3.5 or newer with ML-KEM / X25519MLKEM768 support** available on PATH. The app checks the installed OpenSSL version and disables live scanning if the required version is not available.

## Deploy on Streamlit Community Cloud

1. Create a GitHub repository and upload this folder's contents.
2. In Streamlit Community Cloud, create an app from that repository.
3. Set the main file path to `app.py`.
4. Deploy.

The dashboard and saved datasets work even if the hosting environment does not provide a sufficiently recent OpenSSL build. Live scanning depends on the deployment environment's OpenSSL version and support for ML-KEM.

## Data files

`data/` contains the four completed datasets: `results_pk_final.csv`, `results_global_home.csv`, `results_pk_hotspot.csv`, and `results_global_hotspot.csv`. The app combines these for the two vantage points.

## Safety and scope

The scanner performs TLS handshakes only; it does not fetch page content, authenticate, or test vulnerabilities. Only scan domains for which you have permission. The live interface has a maximum of 10 unique domains per run, applies a pause between domains, and does not expose an unrestricted bulk scan.

## Important measurement note

The live scanner displays OpenSSL process elapsed time, which includes process startup. It is not equivalent to the report's tshark ClientHello-to-ServerHello timing metric. Use the saved benchmark data for the report's timing analysis.
