# DeceptNet-SDN

SDN-based deception system. A Random Forest model detects attack traffic in a Mininet network, and OpenFlow rules redirect the attacker to a honeypot.

## Requirements
Ubuntu, Python 3, Mininet, Open vSwitch (with test controller).
Install Python packages: `pip install -r requirements.txt`

## Run
    cd scripts
    python3 gui_dashboard.py

## Limitations
- The model is trained on a small synthetic dataset (48 samples), so its accuracy does not reflect real-world performance.
- Only the Mininet attacker (10.0.0.100) is monitored.
