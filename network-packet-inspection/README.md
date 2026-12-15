# Network Packet Inspection System for Network Traffic Analysis and Filtering

B.Tech project in Computer Science and Engineering at Jorhat Engineering College.

The Linux gateway monitors IPv4 traffic per device. It learns normal behaviour and uses statistical rules with optional Isolation Forest, dense autoencoder and LSTM autoencoder votes. A PySide6 dashboard explains alerts and lets an administrator manage access using iptables and ipset.

## Local demonstration

Use a compatible Python environment on Linux. From the repository root, run the following commands.

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements.txt
    python main.py

Choose Simulation and Learn baseline before starting capture. Leave automatic blocking off and avoid manual firewall actions during simulation. Simulation shares the application environment with live capture. Use an isolated, authorised lab for tests.

## Live use and optional training

Review the interface, subnet and infrastructure addresses in config.py for your own network. Live capture needs packet capture permissions. Enforcement needs a configured forwarding gateway, iptables, ipset and administrative privileges. A risk classification is a prompt for review.

Collect clean learning data locally. Run python train_models.py after collecting sufficient observations, then enable the models in the dashboard. Training data, device profiles, logs and trained models are excluded from this source distribution. Do not commit private network records.

The dependency list is unpinned. The optional NFQUEUE experiment requires separate system dependencies.
