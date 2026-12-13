"""Panel del servidor central (interfaz gráfica de escritorio).

Hecho con tkinter + ttkbootstrap, como en la práctica "Construcción paso a
paso de una interfaz gráfica" del curso. Se conecta por HTTPS a server.py
(el mismo que reciben los agentes) y muestra:

  * Alertas: tabla coloreada por grado de criticidad, detalle de la línea de
    log y cambio de estado (nueva / en revisión / resuelta / falso positivo).
    Botón para exportar a CSV (csv.DictWriter, como en la práctica de CSV).
  * Agentes: qué equipos están en línea y hace cuánto latieron.
  * Tipos de alerta: CRUD del catálogo (agregar, consultar, actualizar,
    eliminar) que el servidor usa para decidir la criticidad mínima.

Uso (en la laptop del servidor, con server.py corriendo):
  python panel_gui.py
  python panel_gui.py --url https://127.0.0.1:8443
Desde otra máquina hace falta la variable ADMIN_TOKEN (la misma del servidor).

Las peticiones de red se hacen en un hilo aparte: si el servidor tarda, la
ventana no se congela (ver "Secuencia de un evento" en la práctica de GUI).
"""
import argparse
import csv
import os
import queue
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog

import requests
import ttkbootstrap as ttk
from ttkbootstrap.dialogs import Messagebox

HERE = Path(__file__).resolve().parent
REFRESCO_MS = 5000

# Criticidad -> (texto en la tabla, estilo de ttkbootstrap para el color de la fila)
CRITICIDAD = {
    "critical": ("CRÍTICA", "danger"),
    "high": ("ALTA", "warning"),
    "medium": ("MEDIA", "info"),
    "low": ("BAJA", "secondary"),
}
SEVERIDADES = ["low", "medium", "high", "critical"]   # valores del protocolo (no cambiar)
# En pantalla todo va en español; al hablar con el servidor se usan los valores del protocolo.
ETIQUETA = {"low": "baja", "medium": "media", "high": "alta", "critical": "crítica"}
VALOR = {v: k for k, v in ETIQUETA.items()}
ESTADOS = ["nueva", "en revisión", "resuelta", "falso positivo"]
CAMPOS_CSV = ["id", "received_at", "agent_id", "host", "event_time", "severity",
              "agent_severity", "escalated", "category", "reason", "log_line",
              "status", "notes"]

config = {"url": "https://127.0.0.1:8443", "verify": str(HERE / "certs" / "ca.crt"),
          "token": os.environ.get("ADMIN_TOKEN", "")}
cola = queue.Queue()      # resultados que los hilos de red devuelven a la ventana
alertas_por_iid = {}      # iid de la fila en el Treeview -> alerta completa (dict)
# Alerta cuyo estado/notas están en el formulario. El refresco cada 5 s vuelve a
# seleccionar la fila; con esto no se borra lo que el usuario está escribiendo.
formulario = {"alerta_id": None}
tipos_por_iid = {}

#agregado par la ventana emergente -honey
ALERTAR_EN = ("critical", "high")   # criticidades que abren aviso emergente
vistas = {"max_id": None}           # mayor id ya visto; None = primera carga (no avisar)
aviso = {"ventana": None}

# ------------------------------------------------------------------ red

def api(metodo, ruta, **kwargs):
    headers = {"X-Admin-Token": config["token"]} if config["token"] else {}
    r = requests.request(metodo, config["url"] + ruta, headers=headers,
                         verify=config["verify"], timeout=8, **kwargs)
    if r.status_code >= 400:
        try:
            detalle = r.json().get("detail", r.text)
        except ValueError:
            detalle = r.text
        raise RuntimeError(f"{r.status_code}: {detalle}")
    return r.json()


def en_segundo_plano(funcion, al_terminar, al_fallar=None):
    """Ejecuta funcion() en un hilo; su resultado vuelve a la ventana por la cola."""
    def trabajo():
        try:
            cola.put((al_terminar, funcion(), None))
        except Exception as e:  # red caída, certificado, error del servidor...
            cola.put((al_fallar or mostrar_error, None, e))
    threading.Thread(target=trabajo, daemon=True).start()


def procesar_cola():
    """Solo el hilo de la ventana toca los widgets: aquí se aplican los resultados."""
    while not cola.empty():
        callback, resultado, error = cola.get()
        if error is None:
            callback(resultado)
        else:
            callback(error)
    ventana.after(100, procesar_cola)


def mostrar_error(error):
    estado_conexion.config(text=f"Sin conexión con el servidor: {error}", bootstyle="danger")


def hace(segundos):
    if segundos is None:
        return "-"
    segundos = int(segundos)
    if segundos < 60:
        return f"hace {segundos} s"
    if segundos < 3600:
        return f"hace {segundos // 60} min"
    return f"hace {segundos // 3600} h"


# ------------------------------------------------------------------ alertas

def refrescar_alertas():
    params = {"limit": 300}
    if filtro_criticidad.get() != "todas":
        params["severity"] = VALOR[filtro_criticidad.get()]
    if filtro_estado.get() != "todos":
        params["status"] = filtro_estado.get()
    en_segundo_plano(lambda: api("GET", "/api/alerts", params=params), mostrar_alertas)


def mostrar_alertas(alertas):
    seleccion = tabla_alertas.selection()
    seleccionada = alertas_por_iid[seleccion[0]]["id"] if seleccion else None
    tabla_alertas.delete(*tabla_alertas.get_children())
    alertas_por_iid.clear()
    for a in alertas:
        texto, _ = CRITICIDAD.get(a["severity"], (a["severity"] or "?", ""))
        if a.get("escalated"):
            texto += " ↑"
        hora = time.strftime("%d/%m %H:%M:%S", time.localtime(a["received_at"]))
        iid = tabla_alertas.insert("", "end", tags=(a["severity"],), values=(
            a["id"], hora, a["agent_id"], texto, a["category"], a.get("status") or "nueva",
            a["reason"]))
        alertas_por_iid[iid] = a
        if a["id"] == seleccionada:
            tabla_alertas.selection_set(iid)
    abiertas = sum(1 for a in alertas if (a.get("status") or "nueva") in ("nueva", "en revisión"))
    criticas = sum(1 for a in alertas if a["severity"] == "critical"
                   and (a.get("status") or "nueva") == "nueva")
    resumen_alertas.config(text=f"Alertas: {len(alertas)} · sin cerrar: {abiertas} · "
                                f"críticas nuevas: {criticas}")
    estado_conexion.config(text=f"Conectado a {config['url']} · actualizado "
                                f"{time.strftime('%H:%M:%S')}", bootstyle="success")


def al_seleccionar_alerta(_evento=None):
    seleccion = tabla_alertas.selection()
    if not seleccion:
        return
    a = alertas_por_iid[seleccion[0]]
    detalle.config(state="normal")
    detalle.delete("1.0", "end")
    lineas = [
        f"Alerta #{a['id']}  ·  equipo {a['agent_id']} ({a.get('host') or '?'})",
        f"Criticidad: {ETIQUETA.get(a['severity'], a['severity'])}  (el agente dijo: "
        f"{ETIQUETA.get(a.get('agent_severity') or a['severity'], a.get('agent_severity'))})"
        + ("  · ESCALADA por repetición" if a.get("escalated") else ""),
        f"Categoría: {a['category']}",
        f"Motivo: {a['reason']}",
        f"Línea de log: {a.get('log_line') or '(generada por el servidor)'}",
    ]
    if a.get("notes"):
        lineas.append(f"Notas: {a['notes']}")
    detalle.insert("1.0", "\n".join(lineas))
    detalle.config(state="disabled")
    if a["id"] == formulario["alerta_id"]:
        return  # misma alerta (refresco automático): no pisar lo que se está editando
    formulario["alerta_id"] = a["id"]
    combo_estado.set(a.get("status") or "nueva")
    entrada_notas.delete(0, "end")
    entrada_notas.insert(0, a.get("notes") or "")


def cambiar_estado():
    seleccion = tabla_alertas.selection()
    if not seleccion:
        Messagebox.show_warning("Seleccione una alerta de la tabla", "Validación")
        return
    if combo_estado.get() not in ESTADOS:
        Messagebox.show_warning("Elija un estado válido", "Validación")
        return
    alerta_id = alertas_por_iid[seleccion[0]]["id"]
    cuerpo = {"status": combo_estado.get(), "notes": entrada_notas.get().strip()}
    en_segundo_plano(lambda: api("PATCH", f"/api/alerts/{alerta_id}", json=cuerpo),
                     estado_guardado,
                     lambda e: Messagebox.show_error(str(e), "No se pudo actualizar"))


def estado_guardado(alerta):
    estado_conexion.config(text=f"Alerta #{alerta['id']} guardada como '{alerta['status']}'",
                           bootstyle="success")
    formulario["alerta_id"] = None   # que el próximo refresco muestre lo guardado
    refrescar_alertas()


def exportar_csv():
    if not alertas_por_iid:
        Messagebox.show_warning("No hay alertas que exportar", "Exportar")
        return
    ruta = filedialog.asksaveasfilename(
        defaultextension=".csv", filetypes=[("CSV", "*.csv")],
        initialfile=f"alertas_{time.strftime('%Y%m%d_%H%M')}.csv")
    if not ruta:
        return
    # utf-8-sig: Excel en Windows reconoce los acentos con la marca BOM.
    with open(ruta, "w", encoding="utf-8-sig", newline="") as archivo:
        escritor = csv.DictWriter(archivo, fieldnames=CAMPOS_CSV, extrasaction="ignore")
        escritor.writeheader()
        for a in alertas_por_iid.values():
            fila = dict(a)
            fila["received_at"] = time.strftime("%Y-%m-%d %H:%M:%S",
                                                time.localtime(a["received_at"]))
            escritor.writerow(fila)
    Messagebox.show_info(f"{len(alertas_por_iid)} alertas guardadas en\n{ruta}", "Exportar")


# ------------------------------------------------------------------ agentes

def refrescar_agentes():
    en_segundo_plano(lambda: api("GET", "/api/agents"), mostrar_agentes)


def mostrar_agentes(agentes):
    tabla_agentes.delete(*tabla_agentes.get_children())
    for g in agentes:
        estado = g.get("status") or "?"
        tag = {"online": "online", "offline": "offline"}.get(estado, "nunca")
        tabla_agentes.insert("", "end", tags=(tag,), values=(
            g["agent_id"], g.get("host") or "-", g.get("ip") or "-",
            {"online": "en línea", "offline": "SIN LATIDO"}.get(estado, estado),
            hace(g.get("seconds_since_last_seen")),
            (g.get("info") or {}).get("mode", "-")))


# ------------------------------------------------------------------ tipos de alerta (CRUD)

def refrescar_tipos():
    en_segundo_plano(lambda: api("GET", "/api/alert-types"), mostrar_tipos)


def mostrar_tipos(tipos):
    tabla_tipos.delete(*tabla_tipos.get_children())
    tipos_por_iid.clear()
    for t in tipos:
        texto, _ = CRITICIDAD.get(t["severity"], (t["severity"], ""))
        iid = tabla_tipos.insert("", "end", tags=(t["severity"],),
                                 values=(t["id"], t["category"], texto, t.get("pattern") or "",
                                         t["description"] or ""))
        tipos_por_iid[iid] = t


def limpiar_tipo():
    entrada_categoria.delete(0, "end")
    combo_criticidad.set("media")
    entrada_patron.delete(0, "end")
    descripcion_tipo.delete("1.0", "end")
    tabla_tipos.selection_remove(*tabla_tipos.selection())


def leer_formulario_tipo():
    datos = {
        "category": entrada_categoria.get().strip(),
        "severity": VALOR.get(combo_criticidad.get()),
        "description": descripcion_tipo.get("1.0", "end-1c").strip(),
        "pattern": entrada_patron.get().strip(),
    }
    if not datos["category"]:
        Messagebox.show_warning("La categoría no puede estar vacía", "Validación")
        return None
    if datos["severity"] not in SEVERIDADES:
        Messagebox.show_warning("Elija una criticidad de la lista", "Validación")
        return None
    return datos


def tipo_seleccionado():
    seleccion = tabla_tipos.selection()
    if not seleccion:
        Messagebox.show_warning("Seleccione un tipo de la tabla", "Validación")
        return None
    return tipos_por_iid[seleccion[0]]


def al_seleccionar_tipo(_evento=None):
    seleccion = tabla_tipos.selection()
    if not seleccion:
        return
    t = tipos_por_iid[seleccion[0]]
    entrada_categoria.delete(0, "end")
    entrada_categoria.insert(0, t["category"])
    combo_criticidad.set(ETIQUETA.get(t["severity"], t["severity"]))
    entrada_patron.delete(0, "end")
    entrada_patron.insert(0, t.get("pattern") or "")
    descripcion_tipo.delete("1.0", "end")
    descripcion_tipo.insert("1.0", t["description"] or "")


def tras_cambio_tipo(_r):
    limpiar_tipo()
    refrescar_tipos()


def fallo_tipo(error):
    Messagebox.show_error(str(error), "Tipos de alerta")


def agregar_tipo():
    datos = leer_formulario_tipo()
    if datos:
        en_segundo_plano(lambda: api("POST", "/api/alert-types", json=datos),
                         tras_cambio_tipo, fallo_tipo)


def actualizar_tipo():
    t = tipo_seleccionado()
    datos = leer_formulario_tipo() if t else None
    if datos:
        en_segundo_plano(lambda: api("PUT", f"/api/alert-types/{t['id']}", json=datos),
                         tras_cambio_tipo, fallo_tipo)


def eliminar_tipo():
    t = tipo_seleccionado()
    if not t:
        return
    respuesta = Messagebox.yesno(
        f"¿Eliminar el tipo '{t['category']}' del catálogo?\n"
        "Las alertas ya registradas con esa categoría se conservan.", "Confirmar",
        buttons=["Cancelar:secondary", "Eliminar:danger"], localize=False)
    if respuesta == "Eliminar":
        en_segundo_plano(lambda: api("DELETE", f"/api/alert-types/{t['id']}"),
                         tras_cambio_tipo, fallo_tipo)




#agregado a considerar por mi equipo -honey

#modificacion para agregar ventana emergente ante una alerta de criticidad alta

def vigilar_criticas():
    # Consulta aparte y sin filtros, para que no se pierda un aviso si la tabla está filtrada.
    en_segundo_plano(lambda: api("GET", "/api/alerts", params={"limit": 50}),
                     revisar_criticas, lambda e: None)

def revisar_criticas(alertas):
    mayor = max((a["id"] for a in alertas), default=0)
    if vistas["max_id"] is None:       # primera carga: lo que ya existía no se avisa
        vistas["max_id"] = mayor
        return
    nuevas = [a for a in alertas
              if a["id"] > vistas["max_id"] and a["severity"] in ALERTAR_EN]
    vistas["max_id"] = max(vistas["max_id"], mayor)
    if nuevas:
        mostrar_aviso(nuevas)

def mostrar_aviso(nuevas):
    if aviso["ventana"] is not None and aviso["ventana"].winfo_exists():
        aviso["ventana"].destroy()
    nuevas.sort(key=lambda a: SEVERIDADES.index(a["severity"]), reverse=True)
    estilo = CRITICIDAD[nuevas[0]["severity"]][1]
    w = tk.Toplevel(ventana)
    aviso["ventana"] = w
    w.title("ALERTA - requiere atención")
    w.attributes("-topmost", True)      # encima de todo, aunque estés en otra ventana
    w.geometry("520x330")
    marco_aviso = ttk.Frame(w, padding=14)
    marco_aviso.pack(fill="both", expand=True)
    ttk.Label(marco_aviso, text=f"{len(nuevas)} alerta(s) nueva(s) que requieren atención",
              font=("Arial", 14, "bold"), bootstyle=estilo).pack(anchor="w")
    for a in nuevas[:5]:
        texto, _ = CRITICIDAD[a["severity"]]
        ttk.Label(marco_aviso, wraplength=480, justify="left",
                  text=f"\n{texto} · {a['agent_id']} · {a['category']}\n{a['reason']}").pack(anchor="w")
    if len(nuevas) > 5:
        ttk.Label(marco_aviso, text=f"\n... y {len(nuevas) - 5} más en el panel").pack(anchor="w")
    botones_aviso = ttk.Frame(marco_aviso)
    botones_aviso.pack(side="bottom", fill="x", pady=(10, 0))
    ttk.Button(botones_aviso, text="Ver en el panel", bootstyle="danger",
               command=lambda: (pestanas.select(p_alertas), refrescar_alertas(),
                                ventana.deiconify(), ventana.lift(), w.destroy())).pack(side="left")
    ttk.Button(botones_aviso, text="Cerrar", command=w.destroy).pack(side="left", padx=8)
    try:
        import winsound
        winsound.Beep(1000, 400)
    except ImportError:
        ventana.bell()

# ------------------------------------------------------------------ refresco periódico

def refrescar_todo():
    refrescar_alertas()
    refrescar_agentes()
    vigilar_criticas()

def ciclo_refresco():
    if auto_refresco.get():
        refrescar_todo()
    ventana.after(REFRESCO_MS, ciclo_refresco)


def colorear(tabla):
    for severidad, (_, estilo) in CRITICIDAD.items():
        color = getattr(ventana.style.colors, estilo)
        tabla.tag_configure(severidad, foreground=color)


# ------------------------------------------------------------------ ventana

ap = argparse.ArgumentParser(description="Panel del servidor central de alertas")
ap.add_argument("--url", default=config["url"], help="URL del servidor (por defecto %(default)s)")
ap.add_argument("--ca", default=config["verify"], help="certificado de la CA del proyecto")
args = ap.parse_args()
config["url"] = args.url.rstrip("/")
config["verify"] = args.ca if config["url"].startswith("https") else True

ventana = ttk.Window(themename="flatly")
ventana.title("Panel de alertas — servidor central")
ventana.geometry("1180x720")

marco = ttk.Frame(ventana, padding=12)
marco.pack(fill="both", expand=True)

cabecera = ttk.Frame(marco)
cabecera.pack(fill="x")
ttk.Label(cabecera, text="Detección de anomalías en logs", font=("Arial", 18, "bold")).pack(side="left")
auto_refresco = tk.BooleanVar(value=True)
ttk.Checkbutton(cabecera, text="Actualizar cada 5 s", variable=auto_refresco,
                bootstyle="round-toggle").pack(side="right")
ttk.Button(cabecera, text="Actualizar ahora", bootstyle="outline",
           command=refrescar_todo).pack(side="right", padx=8)

estado_conexion = ttk.Label(marco, text="Conectando...", bootstyle="secondary")
estado_conexion.pack(fill="x", pady=(2, 8))

pestanas = ttk.Notebook(marco)
pestanas.pack(fill="both", expand=True)

# ---- pestaña Alertas
p_alertas = ttk.Frame(pestanas, padding=10)
pestanas.add(p_alertas, text="Alertas")

filtros = ttk.Frame(p_alertas)
filtros.grid(row=0, column=0, sticky="ew")
ttk.Label(filtros, text="Criticidad:").pack(side="left")
filtro_criticidad = ttk.Combobox(filtros, values=["todas"] + [ETIQUETA[s] for s in SEVERIDADES[::-1]],
                                 width=10,
                                 state="readonly")
filtro_criticidad.set("todas")
filtro_criticidad.pack(side="left", padx=(4, 12))
ttk.Label(filtros, text="Estado:").pack(side="left")
filtro_estado = ttk.Combobox(filtros, values=["todos"] + ESTADOS, width=14, state="readonly")
filtro_estado.set("todos")
filtro_estado.pack(side="left", padx=(4, 12))
filtro_criticidad.bind("<<ComboboxSelected>>", lambda e: refrescar_alertas())
filtro_estado.bind("<<ComboboxSelected>>", lambda e: refrescar_alertas())
ttk.Button(filtros, text="Exportar CSV", bootstyle="secondary",
           command=exportar_csv).pack(side="right")
resumen_alertas = ttk.Label(filtros, text="")
resumen_alertas.pack(side="right", padx=12)

columnas = ("id", "hora", "agente", "criticidad", "categoria", "estado", "motivo")
tabla_alertas = ttk.Treeview(p_alertas, columns=columnas, show="headings", height=14)
for clave, titulo, ancho in (("id", "#", 50), ("hora", "Recibida", 120), ("agente", "Equipo", 110),
                             ("criticidad", "Criticidad", 90), ("categoria", "Categoría", 170),
                             ("estado", "Estado", 100), ("motivo", "Motivo", 420)):
    tabla_alertas.heading(clave, text=titulo)
    tabla_alertas.column(clave, width=ancho, stretch=(clave == "motivo"))
tabla_alertas.grid(row=1, column=0, sticky="nsew", pady=8)
barra = ttk.Scrollbar(p_alertas, orient="vertical", command=tabla_alertas.yview)
barra.grid(row=1, column=1, sticky="ns", pady=8)
tabla_alertas.configure(yscrollcommand=barra.set)
tabla_alertas.bind("<<TreeviewSelect>>", al_seleccionar_alerta)

detalle = tk.Text(p_alertas, height=6, wrap="word", state="disabled")
detalle.grid(row=2, column=0, columnspan=2, sticky="ew")

acciones = ttk.Frame(p_alertas)
acciones.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(8, 0))
ttk.Label(acciones, text="Estado:").pack(side="left")
combo_estado = ttk.Combobox(acciones, values=ESTADOS, width=14, state="readonly")
combo_estado.pack(side="left", padx=(4, 12))
ttk.Label(acciones, text="Notas:").pack(side="left")
entrada_notas = ttk.Entry(acciones)
entrada_notas.pack(side="left", fill="x", expand=True, padx=(4, 12))
ttk.Button(acciones, text="Guardar estado", bootstyle="success",
           command=cambiar_estado).pack(side="left")
p_alertas.columnconfigure(0, weight=1)
p_alertas.rowconfigure(1, weight=1)

# ---- pestaña Agentes
p_agentes = ttk.Frame(pestanas, padding=10)
pestanas.add(p_agentes, text="Agentes")
tabla_agentes = ttk.Treeview(p_agentes, columns=("agente", "host", "ip", "estado", "latido", "modo"),
                             show="headings")
for clave, titulo, ancho in (("agente", "Agente", 150), ("host", "Host", 150), ("ip", "IP", 130),
                             ("estado", "Estado", 120), ("latido", "Último latido", 130),
                             ("modo", "Modo", 100)):
    tabla_agentes.heading(clave, text=titulo)
    tabla_agentes.column(clave, width=ancho)
tabla_agentes.pack(fill="both", expand=True)

# ---- pestaña Tipos de alerta
p_tipos = ttk.Frame(pestanas, padding=10)
pestanas.add(p_tipos, text="Tipos de alerta")
ttk.Label(p_tipos, text="Catálogo: el servidor registra cada alerta con al menos esta criticidad. "
          "Si el tipo tiene patrón, los agentes lo detectan (lo reciben con el latido).",
          bootstyle="secondary").grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
ttk.Label(p_tipos, text="Categoría:").grid(row=1, column=0, sticky="w")
entrada_categoria = ttk.Entry(p_tipos)
entrada_categoria.grid(row=1, column=1, sticky="ew", pady=4)
ttk.Label(p_tipos, text="Criticidad:").grid(row=2, column=0, sticky="w")
combo_criticidad = ttk.Combobox(p_tipos, values=[ETIQUETA[s] for s in SEVERIDADES],
                                state="readonly", width=12)
combo_criticidad.set("media")
combo_criticidad.grid(row=2, column=1, sticky="w", pady=4)
ttk.Label(p_tipos, text="Patrón (regex, opcional):").grid(row=3, column=0, sticky="w")
entrada_patron = ttk.Entry(p_tipos)
entrada_patron.grid(row=3, column=1, sticky="ew", pady=4)
ttk.Label(p_tipos, text="Descripción:").grid(row=4, column=0, sticky="nw")
descripcion_tipo = tk.Text(p_tipos, height=3, width=40)
descripcion_tipo.grid(row=4, column=1, sticky="ew", pady=4)

botones = ttk.Frame(p_tipos)
botones.grid(row=5, column=0, columnspan=2, sticky="w", pady=10)
ttk.Button(botones, text="Agregar", bootstyle="success", command=agregar_tipo).pack(side="left")
ttk.Button(botones, text="Actualizar selección", bootstyle="info",
           command=actualizar_tipo).pack(side="left", padx=8)
ttk.Button(botones, text="Eliminar selección", bootstyle="danger",
           command=eliminar_tipo).pack(side="left")
ttk.Button(botones, text="Limpiar", command=limpiar_tipo).pack(side="left", padx=8)

tabla_tipos = ttk.Treeview(p_tipos, columns=("id", "categoria", "criticidad", "patron", "descripcion"),
                           show="headings", height=10)
for clave, titulo, ancho in (("id", "#", 50), ("categoria", "Categoría", 220),
                             ("criticidad", "Criticidad", 100), ("patron", "Patrón", 220),
                             ("descripcion", "Descripción", 500)):
    tabla_tipos.heading(clave, text=titulo)
    tabla_tipos.column(clave, width=ancho, stretch=(clave == "descripcion"))
tabla_tipos.grid(row=6, column=0, columnspan=2, sticky="nsew")
tabla_tipos.bind("<<TreeviewSelect>>", al_seleccionar_tipo)
p_tipos.columnconfigure(1, weight=1)
p_tipos.rowconfigure(6, weight=1)

colorear(tabla_alertas)
colorear(tabla_tipos)
tabla_agentes.tag_configure("online", foreground=ventana.style.colors.success)
tabla_agentes.tag_configure("offline", foreground=ventana.style.colors.danger)
tabla_agentes.tag_configure("nunca", foreground=ventana.style.colors.secondary)

procesar_cola()
refrescar_tipos()
ciclo_refresco()
ventana.mainloop()
