# Corrida 4 (2026-12-13): el LLM elige la categoría del catálogo

`python eval/benchmark.py --models qwen2.5:3b mock+qwen2.5:3b mock --catalog eval/catalogo_inicial.json --llm-catalog --out eval/run4_categorias_catalogo`

| modelo | TP | FP | FN | TN | precision | recall | f1 | lat_mean_s | lat_p95_s | errors |
|---|---|---|---|---|---|---|---|---|---|---|
| qwen2.5:3b | 20 | 5 | 0 | 15 | 0.8 | 1.0 | 0.889 | 4.68 | 3.23 | 0 |
| mock+qwen2.5:3b | 20 | 5 | 0 | 15 | 0.8 | 1.0 | 0.889 | 2.02 | 3.24 | 0 |
| mock | 14 | 0 | 6 | 20 | 1.0 | 0.7 | 0.824 | 0.0 | 0.0 | 0 |

Comparación con la corrida 3 (sin lista de categorías): mock+qwen2.5:3b pasa de F1 0.947 (P 1.0, R 0.9, 0 FP)
a 0.889 (P 0.8, R 1.0, 5 FP). Los falsos positivos son 4 `sudo` normales del profesor y un login correcto.
mock no cambia (0.824). La latencia media de qwen2.5:3b (4.68 s) incluye la carga del modelo, que superó
el límite de 60 s del calentamiento. Conclusión: `llm_catalog` queda desactivado por defecto (docs/decisiones.md, D-13).
