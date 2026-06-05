# Secure IoT Network Architecture Using IPv6

A Python and Flask simulation for evaluating a secure IPv6 IoT network architecture. The project compares a baseline unsecured IoT topology against a secured topology using simulated IPsec ESP transport protection, SEND, and CGA-based neighbor discovery protection.

The simulator demonstrates how neighbor discovery spoofing and man-in-the-middle interception affect an IoT network, then shows the security and performance tradeoffs when IPv6 security controls are enabled.

## Features

- Simulated IPv6 IoT LAN with sensors, gateway, monitor, and attacker nodes
- IPv6 address assignment and neighbor cache behavior
- Neighbor Discovery spoofing and MITM attack simulation
- Simulated IPsec ESP encryption for sensor traffic
- Simulated SEND and CGA validation for Neighbor Advertisement protection
- Packet capture, security metrics, latency, throughput, and packet loss reporting
- Flask dashboard with topology visualization, logs, metrics, and generated charts

## Project Structure

```text
.
├── app.py                         # Flask dashboard and API
├── run_all_tests.py               # End-to-end simulation runner
├── capture_screenshots.py         # Helper for capturing UI/report screenshots
├── simulation/
│   ├── attacks/                   # ND spoofing and MITM simulation
│   ├── core/                      # Topology, IPv6, and traffic primitives
│   ├── monitoring/                # Packet capture and performance metrics
│   ├── security/                  # Simulated IPsec, SEND, and CGA controls
│   └── analysis/                  # Report and chart generation
├── static/                        # Dashboard JavaScript and CSS
├── templates/                     # Flask HTML templates
└── simulation/results/            # Sample generated reports and screenshots
```

## Quick Start

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Run the full simulation:

```bash
python run_all_tests.py
```

Start the dashboard:

```bash
python app.py
```

Open the app at:

```text
http://127.0.0.1:5000
```

## Sample Output

Baseline attack view:

![Baseline attack view](simulation/results/screenshots/ui_baseline_results.png)

Secured architecture view:

![Secured architecture view](simulation/results/screenshots/ui_secured_results.png)

Latency comparison:

![Latency comparison chart](simulation/results/charts/latency_comparison.png)

Throughput comparison:

![Throughput comparison chart](simulation/results/charts/throughput_comparison.png)

## Notes

This project is an educational simulation. The IPsec, SEND, and CGA modules model the security behavior needed for experimentation and reporting; they are not production-ready network security implementations.

Generated virtual environments, caches, duplicate export folders, `.docx` requirement files, and PCAP outputs are intentionally excluded from version control.

## License

MIT License. See [LICENSE](LICENSE).
