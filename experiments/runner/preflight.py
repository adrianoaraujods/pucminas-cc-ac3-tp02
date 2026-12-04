#!/usr/bin/env python3
"""Teste de fumaça: verifica se cada modelo responde via OpenCode.
Grava um JSON por modelo em experiments/results/preflight/.
Uso: python3 preflight.py [--timeout 120]
"""
import argparse, json, subprocess, time, datetime, pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROMPT = "Responda apenas com a palavra OK."

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeout", type=int, default=120)
    a = ap.parse_args()
    out = ROOT / "results" / "preflight"
    out.mkdir(parents=True, exist_ok=True)
    version = subprocess.run(["opencode", "--version"], capture_output=True, text=True).stdout.strip()
    for m in json.load(open(ROOT / "models.json"))["models"]:
        t0 = time.time()
        rec = {"model": m["id"], "opencode": version,
               "date": datetime.datetime.now().astimezone().isoformat(timespec="seconds")}
        try:
            r = subprocess.run(["opencode", "run", "-m", m["id"], PROMPT],
                               capture_output=True, text=True, timeout=a.timeout, cwd="/tmp")
            rec.update(returncode=r.returncode, stdout=r.stdout[-500:], stderr=r.stderr[-500:],
                       ok=(r.returncode == 0 and "OK" in r.stdout.upper()))
        except subprocess.TimeoutExpired:
            rec.update(ok=False, error="timeout")
        rec["seconds"] = round(time.time() - t0, 1)
        (out / f"{m['short']}.json").write_text(json.dumps(rec, indent=1, ensure_ascii=False))
        print(f"{m['short']:16} {'OK ' if rec['ok'] else 'FAIL'} {rec['seconds']}s")

if __name__ == "__main__":
    main()
