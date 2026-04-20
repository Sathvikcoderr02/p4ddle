#!/usr/bin/env bash
set -euo pipefail

# Usage:
#   ./run_ids2017.sh /absolute/path/to/ids2017_pcaps [output_folder]
#
# Example:
#   ./run_ids2017.sh /data/CIC-IDS2017 ./ids2017-output

DATASET_DIR="${1:-}"
OUTPUT_DIR="${2:-}"

if [[ -z "${DATASET_DIR}" ]]; then
  echo "Usage: $0 /absolute/path/to/ids2017_pcaps [output_folder]"
  exit 1
fi

if [[ ! -d "${DATASET_DIR}" ]]; then
  echo "Dataset folder not found: ${DATASET_DIR}"
  exit 1
fi

if [[ -z "${OUTPUT_DIR}" ]]; then
  OUTPUT_DIR="${DATASET_DIR}"
fi

echo "[1/3] Installing Python dependencies for parser..."
python3 -m pip install -q h5py pyshark scikit-learn tqdm pandas numpy lxml

echo "[2/3] Parsing IDS2017 PCAPs into flow fragments..."
python3 control-plane/lucid_dataset_parser.py \
  --dataset_type IDS2017 \
  --dataset_folder "${DATASET_DIR}" \
  --output_folder "${OUTPUT_DIR}" \
  --packets_per_flow 10 \
  --dataset_id IDS2017 \
  --traffic_type all \
  --time_window 4 \
  --p4_compatible

echo "[3/3] Running preprocessing split/balance step..."
python3 control-plane/lucid_dataset_parser.py \
  --preprocess_folder "${OUTPUT_DIR}"

echo "Done. Output files written under: ${OUTPUT_DIR}"
