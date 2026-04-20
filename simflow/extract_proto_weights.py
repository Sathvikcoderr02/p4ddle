#!/usr/bin/env python3
"""
Compute ICMP/UDP/TCP packet counts from PCAPs in a folder (for sim.ini ProtoWeights).

Usage:
  python3 extract_proto_weights.py /path/to/pcap_folder

Prints a line suitable for sim.ini:
  ProtoWeights = w_icmp,w_udp,w_tcp
"""
import glob
import os
import sys

try:
    import pyshark
except ImportError:
    print("Install pyshark: pip install pyshark", file=sys.stderr)
    sys.exit(1)


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 extract_proto_weights.py <folder_with_pcaps>", file=sys.stderr)
        sys.exit(1)
    folder = sys.argv[1]
    files = sorted(glob.glob(os.path.join(folder, "*.pcap")) + glob.glob(os.path.join(folder, "*.pcapng")))
    if not files:
        print(f"No .pcap/.pcapng files in {folder}", file=sys.stderr)
        sys.exit(1)

    counts = {1: 0, 6: 0, 17: 0, "other": 0}
    for path in files:
        cap = pyshark.FileCapture(path, keep_packets=False)
        for pkt in cap:
            try:
                p = int(pkt.ip.proto)
                if p in counts:
                    counts[p] += 1
                else:
                    counts["other"] += 1
            except Exception:
                counts["other"] += 1
        cap.close()

    tot = counts[1] + counts[6] + counts[17] + counts["other"]
    if tot == 0:
        print("Zero IP packets counted.", file=sys.stderr)
        sys.exit(1)

    w_icmp = 100.0 * counts[1] / tot
    w_udp = 100.0 * counts[17] / tot
    w_tcp = 100.0 * counts[6] / tot
    print(f"# From {len(files)} file(s), {tot} IP packets")
    print(f"ProtoWeights = {w_icmp:.4f},{w_udp:.4f},{w_tcp:.4f}")


if __name__ == "__main__":
    main()
