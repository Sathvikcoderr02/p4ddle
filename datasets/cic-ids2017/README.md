# CIC-IDS2017 protocol profile (for `simflow`)

The official `MachineLearningCSV.zip` from UNB could not be fetched automatically from this environment (HTTP returns an HTML landing page).  
For Table~3 we therefore use **`synthetic_benign_mix.pcap`**: a minimal PCAP generated with Scapy whose **TCP/UDP/ICMP packet counts** match a **CIC-IDS2017-style benign mix** (TCP-heavy enterprise traffic, non‑zero ICMP/UDP).

To replace this with **real** CIC-IDS2017 traffic:

1. Download PCAPs or CSV from [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html).
2. Run:

```bash
python3 ../../simflow/extract_proto_weights.py /path/to/your/IDS2017_pcaps
```

3. Paste `ProtoWeights` into `simflow/sim.ini` and run `python3 sim.py`.
