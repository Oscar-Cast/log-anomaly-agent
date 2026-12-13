"""Evalúa uno o varios modelos de Ollama sobre eval/dataset.jsonl.

Mide: precisión, recall, F1, falsos positivos/negativos y latencia por línea.
Guarda resultados en eval/results_<modelo>.csv y un resumen en eval/summary.md.

Uso (desde la carpeta del proyecto):
  python eval/benchmark.py --models llama3.2:3b qwen2.5:3b
  python eval/benchmark.py --models mock            # sin Ollama (línea base heurística)
  python eval/benchmark.py --models mock+qwen2.5:3b # combinado: reglas y, si no coinciden, LLM
  python eval/benchmark.py --models qwen2.5:3b --catalog eval/catalogo_inicial.json --llm-catalog \
      --out eval/run4_categorias_catalogo   # el LLM elige la categoría del catálogo del servidor
"""
import argparse
import csv
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "agent"))
import agent  # noqa: E402


def run_model(model, rows, ollama_url, llm_catalog=False):
    if model.startswith("mock+"):  # cascada, igual que el agente: agent.analyze_cascade
        cfg = {"ollama_url": ollama_url, "model": model.split("+", 1)[1], "llm_catalog": llm_catalog}
        fn = agent.analyze_cascade
    else:
        cfg = {"ollama_url": ollama_url, "model": model, "llm_catalog": llm_catalog}
        fn = agent.analyze_mock if model == "mock" else agent.analyze_with_ollama
    if model != "mock":  # calentamiento: la primera llamada carga el modelo en memoria
        try:
            fn(cfg, "warmup: session opened for user test")
        except Exception as e:
            print(f"  (calentamiento falló: {e})")
    results = []
    for i, r in enumerate(rows, 1):
        t0 = time.perf_counter()
        try:
            v = fn(cfg, r["line"])
            pred = bool(v.get("anomaly"))
            err = ""
        except Exception as e:
            v, pred, err = {}, False, str(e)[:80]
        dt = time.perf_counter() - t0
        results.append({
            "line": r["line"], "truth": r["anomaly"], "pred": pred,
            "severity": v.get("severity", ""), "category": v.get("category", ""),
            "reason": v.get("reason", ""), "seconds": round(dt, 3), "error": err,
        })
        print(f"  [{i}/{len(rows)}] truth={r['anomaly']!s:5} pred={pred!s:5} {dt:5.2f}s")
    return results


def metrics(results):
    tp = sum(r["truth"] and r["pred"] for r in results)
    fp = sum((not r["truth"]) and r["pred"] for r in results)
    fn = sum(r["truth"] and not r["pred"] for r in results)
    tn = sum((not r["truth"]) and not r["pred"] for r in results)
    p = tp / (tp + fp) if tp + fp else 0.0
    rc = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * rc / (p + rc) if p + rc else 0.0
    secs = [r["seconds"] for r in results]
    return {
        "TP": tp, "FP": fp, "FN": fn, "TN": tn,
        "precision": round(p, 3), "recall": round(rc, 3), "f1": round(f1, 3),
        "lat_mean_s": round(statistics.mean(secs), 2),
        "lat_p95_s": round(sorted(secs)[int(0.95 * (len(secs) - 1))], 2),
        "errors": sum(1 for r in results if r["error"]),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", nargs="+", default=["llama3.2:3b"])
    ap.add_argument("--dataset", default=str(ROOT / "eval" / "dataset.jsonl"))
    ap.add_argument("--ollama-url", default="http://localhost:11434")
    ap.add_argument("--catalog", help="JSON del catálogo ({'version','types'}), como lo recibe el agente")
    ap.add_argument("--llm-catalog", action="store_true",
                    help="pasar al LLM las categorías del catálogo (opción llm_catalog del agente)")
    ap.add_argument("--out", default=str(ROOT / "eval"), help="carpeta de resultados")
    args = ap.parse_args()
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    if args.catalog:
        agent.apply_catalog(json.loads(Path(args.catalog).read_text(encoding="utf-8")), args.catalog)

    rows = [json.loads(l) for l in Path(args.dataset).read_text(encoding="utf-8").splitlines() if l.strip()]
    print(f"{len(rows)} líneas ({sum(r['anomaly'] for r in rows)} anómalas)")

    summary = {}
    for model in args.models:
        print(f"\n== {model} ==")
        res = run_model(model, rows, args.ollama_url, args.llm_catalog)
        summary[model] = metrics(res)
        out = out_dir / f"results_{model.replace(':', '_').replace('/', '_')}.csv"
        with open(out, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(res[0].keys()))
            w.writeheader()
            w.writerows(res)

    cols = ["TP", "FP", "FN", "TN", "precision", "recall", "f1", "lat_mean_s", "lat_p95_s", "errors"]
    lines = ["| modelo | " + " | ".join(cols) + " |", "|" + "---|" * (len(cols) + 1)]
    for m, s in summary.items():
        lines.append(f"| {m} | " + " | ".join(str(s[c]) for c in cols) + " |")
    table = "\n".join(lines)
    (out_dir / "summary.md").write_text(table + "\n", encoding="utf-8")
    print("\n" + table)


if __name__ == "__main__":
    main()
