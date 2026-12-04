"""Caminhos e constantes do experimento CVE-2011-4885."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS_DIR = ROOT / "results"
RAW_DIR = RESULTS_DIR / "raw"
FIGURES_DIR = RESULTS_DIR / "figures"
CALIBRATION_CSV = RESULTS_DIR / "calibration.csv"
SUMMARY_CSV = RESULTS_DIR / "summary.csv"
SUMMARY_AGG_CSV = RESULTS_DIR / "summary_aggregated.csv"

IMAGES = {
    "5.3.8": "php538-apache:latest",
    "5.3.9": "php539-apache:latest",
    "5.3.9-100k": "php539-apache:latest",
}

DEFAULT_PORT = 18080
DEFAULT_LEGIT_RATE = 20.0
DEFAULT_DURATION = 20.0
DEFAULT_REPS = 3
DEFAULT_WARMUP = 2.0
DEFAULT_K = 16000
