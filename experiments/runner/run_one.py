#!/usr/bin/env python3
"""Executa UMA execução (modelo, tarefa, versão, repetição) e grava um JSON em results/runs/.
Retomável: se o arquivo de saída existir, pula.
Uso: run_one.py --model SHORT --task t1_level0 --version vuln|fixed --rep N [--timeout 1500]
"""
import argparse, json, subprocess, time, datetime, pathlib, sys

ROOT = pathlib.Path(__file__).resolve().parents[1]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--task", required=True)
    ap.add_argument("--version", required=True, choices=["vuln", "fixed"])
    ap.add_argument("--rep", type=int, required=True)
    ap.add_argument("--timeout", type=int, default=1500)
    a = ap.parse_args()

    models = {m["short"]: m["id"] for m in json.load(open(ROOT / "models.json"))["models"]}
    out = ROOT / "results" / "runs" / f"{a.task}__{a.model}__{a.version}__r{a.rep}.json"
    if out.exists():
        print("skip", out.name); return
    out.parent.mkdir(parents=True, exist_ok=True)
    prompt = (ROOT / "prompts" / f"{a.task}.md").read_text()
    cwd = ROOT / "work" / a.version

    rec = {"model": models[a.model], "task": a.task, "version": a.version, "rep": a.rep,
           "date": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
           "opencode": subprocess.run(["opencode", "--version"], capture_output=True, text=True).stdout.strip()}
    t0 = time.time()
    events, err = [], ""
    try:
        r = subprocess.run(["opencode", "run", "--agent", "auditor", "-m", models[a.model],
                            "--format", "json", "--archived", prompt],
                           capture_output=True, text=True, timeout=a.timeout, cwd=cwd)
        err = r.stderr[-1000:]
        rec["returncode"] = r.returncode
        rec["stdout_tail"] = r.stdout[-1500:]
        for line in r.stdout.splitlines():
            try: events.append(json.loads(line))
            except ValueError: pass
    except subprocess.TimeoutExpired as e:
        rec["error"] = "timeout"
        for line in (e.stdout or b"").decode(errors="replace").splitlines() if isinstance(e.stdout, bytes) else (e.stdout or "").splitlines():
            try: events.append(json.loads(line))
            except ValueError: pass
    rec["seconds"] = round(time.time() - t0, 1)

    tok = {"input": 0, "output": 0, "reasoning": 0, "cache_read": 0}
    tools, texts = [], []
    for e in events:
        p = e.get("part", {})
        if e.get("type") == "step_finish":
            t = p.get("tokens") or {}
            tok["input"] += t.get("input", 0); tok["output"] += t.get("output", 0)
            tok["reasoning"] += t.get("reasoning", 0); tok["cache_read"] += (t.get("cache") or {}).get("read", 0)
        elif e.get("type") == "tool_use":
            tools.append({"tool": p.get("tool"), "input": p.get("state", {}).get("input"),
                          "status": p.get("state", {}).get("status")})
        elif e.get("type") == "text":
            texts.append(p.get("text", ""))
    final = texts[-1] if texts else ""
    rec["other_events"] = [e for e in events if e.get("type") not in ("tool_use", "step_start", "step_finish", "text")][:10]
    rec["incomplete"] = (rec.get("returncode") not in (0, None)) or not final
    rec.update(tokens=tok, tool_calls=len(tools), tools=tools, final_text=final, stderr_tail=err,
               rate_limited=("429" in err) or any((e.get("error") or {}).get("status") == 429 for e in events), n_events=len(events))
    # extrai o JSON final, se houver
    try:
        s, e_ = final.rfind('{"findings"'), final.rfind("}")
        rec["parsed"] = json.loads(final[s:e_ + 1]) if s >= 0 else None
    except ValueError:
        rec["parsed"] = None
    out.write_text(json.dumps(rec, indent=1, ensure_ascii=False))
    print(f"{out.name}: {rec['seconds']}s tok_in={tok['input']} tok_out={tok['output']} calls={len(tools)} parsed={'yes' if rec['parsed'] else 'no'}")

if __name__ == "__main__":
    main()
