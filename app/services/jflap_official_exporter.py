"""
Capa de Exportación y Serialización JFF para JFLAP 7.1 (AFD Completos con qT y Alternativos Ligeros).

Propósito:
  - Leer en modo de solo lectura (sin mutar) los modelos formales generados por
    `get_formal_automaton_pair(tok_type)` en `jflap_service.py`, sin modificar los motores
    de construcción de autómatas (`automata_engine.py`).
  - Priorizar la exportación de los 10 AFD completos con estado trampa `qT`:
      * Conserva exactamente los mismos estados, estado inicial, estados finales y transiciones.
      * En `AFD_STRING`, totaliza las 4 transiciones de espacio `' '` hacia `qT`
        (`(q0,' ')→qT`, `(q2,' ')→qT`, `(q3,' ')→qT`, `(qT,' ')→qT`) junto con `(q1,' ')→q1`,
        completando exactamente 5 × 95 = 475 transiciones sobre Σ_STRING (ASCII 32..126).
      * En los otros 9 AFD, mantiene exactamente |Q| × 94 transiciones sobre Σ_ASCII (33..126).
  - Codificar EXCLUSIVAMENTE la etiqueta de transición cuyo símbolo literal sea `'['` (ASCII 91)
    como `[[-[]` dentro del elemento `<read>`, evitando el fallo `StringIndexOutOfBoundsException`
    de `FSAStepByStateSimulator` en JFLAP 7.1 (compilación 2018) sin alterar el lenguaje formal
    ni sustituir otros corchetes del documento XML.
  - Conservar la exportación de los 10 AFND de Thompson (aplicando `[[-[]` únicamente a la
    transición de `'['` en `AFND_STRING`, ya que los otros 9 AFND no contienen `'['`) y
    mantener los AFD ligeros sin `qT` únicamente como alternativa secundaria.
"""

from collections import deque
import copy
import io
import math
import zipfile
from xml.sax.saxutils import escape as xml_escape

from app.services.automata_engine import (
    SIGMA_ASCII,
    TOKEN_FORMAL_REGEX_AST_SPECS,
    expand_atomic_label,
)
from app.services.jflap_service import get_formal_automaton_pair

TOKENS_ORDER = (
    "TIMESTAMP",
    "IP",
    "SEVERITY",
    "EVENT_TYPE",
    "STRING",
    "NUMBER",
    "LBRACE",
    "RBRACE",
    "COLON",
    "COMMA",
)

SIGMA_STRING_95 = tuple([" "] + list(SIGMA_ASCII))
JFLAP_LITERAL_LBRACKET_ENCODED = "[[-[]"
# Estados dentro de ε-clausura(q7) con transiciones no-ε salientes en AFND_STRING:
# compensan en la exportación JFF la omisión de ClosureTaker.getClosure en la rama
# `if (label.contains("["))` de FSAStepWithClosureSimulator (JFLAP 7.1 estándar).
AFND_STRING_JFLAP71_COMPAT_ORIGIN = "q4"
AFND_STRING_JFLAP71_COMPAT_TARGETS = ("q4", "q5", "q3")


def encode_jflap_read_symbol(sym):
    """
    Codifica exclusivamente el carácter literal '[' (ASCII 91) como '[[-[]' para
    compatibilidad con la evaluación de rangos [a-b] en JFLAP 7.1 (compilación 2018).
    Cualquier otro símbolo (incluido el espacio ' ' o '') se devuelve sin alteración.
    """
    if sym == "[":
        return JFLAP_LITERAL_LBRACKET_ENCODED
    return sym


def decode_jflap_read_symbol(sym):
    """
    Interpreta la codificación especial '[[-[]' de JFLAP 7.1 como el único carácter
    literal '[' (ASCII 91) para las verificaciones formales de equivalencia y transición.
    """
    if sym == JFLAP_LITERAL_LBRACKET_ENCODED:
        return "["
    return sym


# Corpus estructurado de pruebas (aceptación y rechazo léxico) para validación
# automatizada y pruebas manuales en JFLAP 7.1 (Input -> Multiple Run).
JFLAP_VERIFICATION_CORPUS = {
    "TIMESTAMP": {
        "accept": [
            "2026-10-17T08:43:29",
            "2024-02-29T23:59:59",
            "2027-02-29T12:35:42",  # Aceptado léxicamente por ER/AFD; rechazado luego en fase semántica
            "2000-01-01T00:00:00",
            "2099-12-31T23:59:59",
        ],
        "reject": [
            "2026-13-17T08:43:29",
            "2026-00-10T08:43:29",
            "2026-10-32T08:43:29",
            "2026-10-12T24:00:00",
            "2026-10-12T12:60:00",
            "2026-10-28T07:15:30Z",
            "2026-10-17",
            "2026",
            "[2026-10-17T08:43:29",
        ],
    },
    "IP": {
        "accept": [
            "192.168.1.10",
            "10.0.0.5",
            "0.0.0.0",
            "255.255.255.255",
            "192.168.001.10",  # Aceptado léxicamente; rechazado en fase semántica (cero inicial)
            "192.168.256.10",  # Aceptado léxicamente; rechazado en fase semántica (>255)
        ],
        "reject": [
            "192.168.1",
            "192.168.1.10.5",
            "192.168..1",
            "1234.1.1.1",
            "192.168.1.a",
            ".168.1.1",
            "[192.168.1.10]",
        ],
    },
    "SEVERITY": {
        "accept": [
            "INFO",
            "WARNING",
            "ERROR",
            "CRITICAL",
        ],
        "reject": [
            "DEBUG",
            "ERR",
            "WARN",
            "INFOO",
            "error",
            "CRITICAL1",
            "[ERROR]",
        ],
    },
    "EVENT_TYPE": {
        "accept": [
            "LOGIN_FAILED",
            "PRIVILEGE_ESCALATION",
            "PORT_SCAN",
            "A",
            "ALERT_A_B",
        ],
        "reject": [
            "_LOGIN",
            "LOGIN_",
            "LOGIN__FAILED",
            "LOGIN_1",
            "login_failed",
            "LOGIN-FAILED",
            "LOGIN[0]",
        ],
    },
    "STRING": {
        "accept": [
            '""',
            '"admin"',
            '"usuario123"',
            '"hola mundo"',
            '"texto con espacios"',
            r'"usr\"admin"',
            r'"linea1\nlinea2\t\\ok\/"',
            '"clave[0]"',
            '"["',
            '"[["',
            r'"[\n"',
        ],
        "reject": [
            "admin",
            '"sin_cierre',
            'sin_apertura"',
            '"escape_invalido\\x"',
            '"doble"extra',
            '"',
            ' "admin"',        # Espacio inicial fuera de comillas -> q0 --' '--> qT
            '"admin" ',        # Espacio final tras comilla de cierre -> q3 --' '--> qT
            '"a\\ b"',         # Escape de espacio inválido -> q2 --' '--> qT
        ],
    },
    "NUMBER": {
        "accept": [
            "0",
            "5",
            "42",
            "2026",
            "1000000000",
        ],
        "reject": [
            "00",
            "007",
            "0123",
            "-5",
            "3.14",
            "12a",
            "[5]",
        ],
    },
    "LBRACE": {
        "accept": ["{"],
        "reject": ["{{", "}", "[", "a"],
    },
    "RBRACE": {
        "accept": ["}"],
        "reject": ["}}", "{", "]", "[", "a"],
    },
    "COLON": {
        "accept": [":"],
        "reject": ["::", ";", ",", "[", "a"],
    },
    "COMMA": {
        "accept": [","],
        "reject": [",,", ".", ":", "[", "a"],
    },
}


def compute_clean_jflap_coordinates(states, atomic_transitions):
    """
    Calcula coordenadas (x, y) claras y sin superposiciones para JFLAP 7.1,
    respetando flujo topológico izquierda-a-derecha con separación mínima >= 95 px.
    Si existe estado trampa `qT`, se ubica en una banda inferior dedicada debajo de
    los estados activos. No modifica los diccionarios de estado recibidos.
    """
    if not states:
        return {}

    non_trap = [s for s in states if not (s.get("trap") or s["id"] == "qT")]
    trap_states = [s for s in states if (s.get("trap") or s["id"] == "qT")]

    state_ids = [s["id"] for s in non_trap]
    state_order = {sid: idx for idx, sid in enumerate(state_ids)}
    initial_id = next((s["id"] for s in non_trap if s.get("initial")), state_ids[0])

    adj = {sid: [] for sid in state_ids}
    rev = {sid: [] for sid in state_ids}
    for tr in atomic_transitions:
        u = tr["from"]
        v = tr["to"]
        if u in adj and v in adj and u != v:
            if v not in adj[u]:
                adj[u].append(v)
            if u not in rev[v]:
                rev[v].append(u)

    levels = {initial_id: 0}
    queue = deque([initial_id])
    while queue:
        u = queue.popleft()
        for v in adj[u]:
            if v not in levels:
                levels[v] = levels[u] + 1
                queue.append(v)

    for sid in state_ids:
        if sid not in levels:
            levels[sid] = 0

    by_lvl = {}
    for sid in state_ids:
        by_lvl.setdefault(levels[sid], []).append(sid)

    max_lvl = max(by_lvl.keys()) if by_lvl else 0

    row_rank = {}
    for lvl in range(max_lvl + 1):
        group = by_lvl.get(lvl, [])
        if lvl == 0:
            group.sort(key=lambda s: state_order[s])
        else:
            def _bary(sid):
                preds = [row_rank[p] for p in rev[sid] if p in row_rank]
                if preds:
                    return (sum(preds) / len(preds), state_order[sid])
                return (float(state_order[sid]), state_order[sid])
            group.sort(key=_bary)
        for idx, sid in enumerate(group):
            row_rank[sid] = float(idx)
        by_lvl[lvl] = group

    margin_x = 100.0
    margin_y = 110.0
    y_step = 115.0

    if max_lvl <= 13:
        x_step = 150.0 if max_lvl <= 7 else 135.0
        max_rows = max((len(g) for g in by_lvl.values()), default=1)
        center_y = margin_y + ((max_rows - 1) * y_step) / 2.0
        coords = {}
        for lvl in range(max_lvl + 1):
            group = by_lvl.get(lvl, [])
            k = len(group)
            for idx, sid in enumerate(group):
                x = margin_x + lvl * x_step
                if k == 1:
                    y = center_y
                else:
                    y = center_y + (idx - (k - 1) / 2.0) * y_step
                coords[sid] = (round(x, 1), round(y, 1))
    else:
        split_lvl = (max_lvl + 1) // 2
        x_step = 130.0
        band0_max_rows = max((len(by_lvl.get(l, [])) for l in range(split_lvl)), default=1)
        band1_max_rows = max((len(by_lvl.get(l, [])) for l in range(split_lvl, max_lvl + 1)), default=1)

        band0_center = margin_y + ((band0_max_rows - 1) * y_step) / 2.0
        band0_bottom = band0_center + ((band0_max_rows - 1) * y_step) / 2.0
        band_gap = 180.0
        band1_top = band0_bottom + band_gap
        band1_center = band1_top + ((band1_max_rows - 1) * y_step) / 2.0

        coords = {}
        for lvl in range(max_lvl + 1):
            group = by_lvl.get(lvl, [])
            k = len(group)
            if lvl < split_lvl:
                col = lvl
                cy = band0_center
            else:
                col = lvl - split_lvl
                cy = band1_center
            for idx, sid in enumerate(group):
                x = margin_x + col * x_step
                if k == 1:
                    y = cy
                else:
                    y = cy + (idx - (k - 1) / 2.0) * y_step
                coords[sid] = (round(x, 1), round(y, 1))

    if trap_states:
        xs = [c[0] for c in coords.values()] if coords else [margin_x]
        ys = [c[1] for c in coords.values()] if coords else [margin_y]
        trap_x = round((min(xs) + max(xs)) / 2.0, 1)
        trap_y = round(max(ys) + 175.0, 1)
        for idx, tr_st in enumerate(trap_states):
            coords[tr_st["id"]] = (round(trap_x + idx * 140.0, 1), trap_y)

    min_sep = 95.0
    ids_list = list(coords.keys())
    for _ in range(10):
        adjusted = False
        for i in range(len(ids_list)):
            for j in range(i + 1, len(ids_list)):
                u, v = ids_list[i], ids_list[j]
                ux, uy = coords[u]
                vx, vy = coords[v]
                if math.hypot(ux - vx, uy - vy) < min_sep:
                    coords[v] = (round(vx, 1), round(vy + min_sep, 1))
                    adjusted = True
        if not adjusted:
            break

    return coords


def _escape_xml_text(text):
    """Escapa caracteres XML preservando literalmente el espacio ASCII 32."""
    return xml_escape(text, entities={'"': "&quot;", "'": "&apos;"})


def _serialize_jff_xml(states, edges, mode_desc, coords):
    """
    Serializa un autómata a XML JFLAP 7.1 codificando EXCLUSIVAMENTE el carácter
    literal '[' (ASCII 91) en el nodo `<read>` como `[[-[]`, preservando `<read> </read>`
    (ASCII 32) y `<read/>` (transición ε en AFND).
    """
    id_to_xml_idx = {s["id"]: idx for idx, s in enumerate(states)}

    xml_lines = [
        '<?xml version="1.0" encoding="UTF-8" standalone="no"?>',
        f"<!-- {mode_desc} -->",
        "<structure>",
        "  <type>fa</type>",
        "  <automaton>",
    ]

    for idx, s in enumerate(states):
        sid = s["id"]
        x, y = coords[sid]
        xml_lines.append(f'    <state id="{idx}" name="{_escape_xml_text(sid)}">')
        xml_lines.append(f"      <x>{x:.1f}</x>")
        xml_lines.append(f"      <y>{y:.1f}</y>")
        if s.get("initial"):
            xml_lines.append("      <initial/>")
        if s.get("final") and not s.get("trap") and sid != "qT":
            xml_lines.append("      <final/>")
        xml_lines.append("    </state>")

    for edge in edges:
        u_idx = id_to_xml_idx[edge["from"]]
        v_idx = id_to_xml_idx[edge["to"]]
        sym = encode_jflap_read_symbol(edge["read"])
        xml_lines.append("    <transition>")
        xml_lines.append(f"      <from>{u_idx}</from>")
        xml_lines.append(f"      <to>{v_idx}</to>")
        if sym == "":
            xml_lines.append("      <read/>")
        elif sym == " ":
            xml_lines.append("      <read> </read>")
        else:
            xml_lines.append(f"      <read>{_escape_xml_text(sym)}</read>")
        xml_lines.append("    </transition>")

    xml_lines.append("  </automaton>")
    xml_lines.append("</structure>")
    return "\n".join(xml_lines)


def build_complete_dfa_atomic_transitions(tok_type):
    """
    Construye la lista exacta de transiciones atómicas de la función de transición total
    del AFD completo con qT sin mutar `afd_model`:
      - Para STRING: función total sobre Σ_STRING (95 símbolos, ASCII 32..126) -> 5 × 95 = 475
        transiciones (incluye q1 --' '--> q1 y las 4 transiciones de ' ' hacia qT desde q0, q2, q3, qT).
      - Para los otros 9 tokens: función total sobre Σ_ASCII (94 símbolos, ASCII 33..126) -> |Q| × 94.
    """
    afd_model, _, _ = get_formal_automaton_pair(tok_type)
    states = copy.deepcopy(afd_model.states)
    grouped = copy.deepcopy(afd_model.grouped_transitions)

    alphabet = SIGMA_STRING_95 if tok_type == "STRING" else tuple(SIGMA_ASCII)
    productive_by_origin = {s["id"]: {} for s in states}

    for tr in grouped:
        u = tr["from"]
        v = tr["to"]
        if u == "qT" or v == "qT":
            continue
        for sym in expand_atomic_label(tr["label"]):
            if sym in ("", "ε", "λ"):
                continue
            if sym in alphabet and sym not in productive_by_origin[u]:
                productive_by_origin[u][sym] = v

    full_edges = []
    for s in states:
        u = s["id"]
        prod_map = productive_by_origin[u]
        for ch in alphabet:
            dest = prod_map.get(ch, "qT")
            full_edges.append({"from": u, "to": dest, "read": ch})

    return states, full_edges, alphabet


def build_jflap71_compatible_afnd_transitions(tok_type):
    """
    Construye la lista de transiciones atómicas del AFND exportado sin mutar `afnd_model`:
      - Para los 9 tokens sin literal '[': conserva exactamente las transiciones Thompson originales.
      - Para STRING: genera un AFND-ε basado en Thompson con adaptación de compatibilidad JFLAP 7.1
        (NO es una construcción Thompson estricta). Conserva las 112 transiciones originales de
        Thompson (incluida q4 --'['--> q7) y añade exactamente 3 transiciones ε-equivalentes
        q4 --'['--> {q4, q5, q3} (todos en ε-clausura(q7)), totalizando 115 transiciones.
    """
    _, afnd_model, _ = get_formal_automaton_pair(tok_type)
    states = copy.deepcopy(afnd_model.states)
    raw_edges = copy.deepcopy(afnd_model.atomic_transitions)

    if tok_type != "STRING":
        return states, raw_edges

    adapted_edges = []
    inserted = False
    for edge in raw_edges:
        adapted_edges.append(edge)
        if (
            not inserted
            and edge["from"] == AFND_STRING_JFLAP71_COMPAT_ORIGIN
            and edge["to"] == "q7"
            and edge["read"] == "["
        ):
            for tgt in AFND_STRING_JFLAP71_COMPAT_TARGETS:
                adapted_edges.append({
                    "from": AFND_STRING_JFLAP71_COMPAT_ORIGIN,
                    "to": tgt,
                    "read": "[",
                })
            inserted = True

    if not inserted:
        raise RuntimeError("No se encontró la arista Thompson q4 --'['--> q7 en AFND_STRING")

    return states, adapted_edges


def export_complete_jff_xml(tok_type, is_afnd=False):
    """
    Exporta el autómata COMPLETO principal (AFD con estado trampa qT totalizado o AFND):
      - Conserva exactamente todos los estados, iniciales y finales del modelo formal.
      - En AFD_STRING completa exactamente 5 × 95 = 475 transiciones sobre Σ_STRING (32..126).
      - En los otros 9 AFD mantiene exactamente |Q| × 94 transiciones sobre Σ_ASCII (33..126).
      - En los 9 AFND sin literal '[' conserva la construcción estricta de Thompson (ε ∉ Σ).
      - En AFND_STRING exporta un AFND-ε basado en Thompson con adaptación de compatibilidad
        JFLAP 7.1 (EXP1: 115 transiciones = 112 Thompson + q4 --'[[-[]'--> {q4, q5, q3}).
      - Codifica únicamente el literal '[' (ASCII 91) como '[[-[]' en `<read>` para JFLAP 7.1.
    """
    if tok_type not in TOKENS_ORDER:
        raise ValueError(f"Categoría de token no válida: {tok_type!r}")

    er_formal = TOKEN_FORMAL_REGEX_AST_SPECS.get(tok_type, "")

    if is_afnd:
        states, edges = build_jflap71_compatible_afnd_transitions(tok_type)
        sigma_txt = "Σ_STRING (32..126, 95 símb.)" if tok_type == "STRING" else "Σ_ASCII (33..126, 94 símb.)"
        if tok_type == "STRING":
            mode_desc = (
                f"AFND-ε basado en Thompson con adaptación de compatibilidad JFLAP 7.1 "
                f"(no Thompson estricto) para STRING | ER={er_formal} | "
                f"|Q'|={len(states)}, |δ'|={len(edges)} (112 Thompson + 3 aristas ε-equivalentes "
                f"δ'(q4, '[') = {{q7, q4, q5, q3}} en ε-clausura(q7), literal '[' como '[[-[]'), "
                f"Σ={sigma_txt} (ε ∉ Σ)"
            )
        else:
            mode_desc = (
                f"AFND de Thompson para {tok_type} | ER={er_formal} | "
                f"|Q'|={len(states)}, |δ'|={len(edges)}, Σ={sigma_txt} (ε ∉ Σ)"
            )
    else:
        states, edges, alphabet = build_complete_dfa_atomic_transitions(tok_type)
        sigma_txt = "Σ_STRING (32..126, 95 símb.)" if tok_type == "STRING" else "Σ_ASCII (33..126, 94 símb.)"
        mode_desc = (
            f"AFD Completo con estado trampa qT para {tok_type} | ER={er_formal} | "
            f"|Q|={len(states)}, |Σ|={len(alphabet)} ({sigma_txt}), |δ|={len(edges)} (función total) | "
            f"literal '[' (ASCII 91) codificado como '[[-[]' para JFLAP 7.1"
        )

    coords = compute_clean_jflap_coordinates(states, edges)
    return _serialize_jff_xml(states, edges, mode_desc, coords)


def export_official_jflap_xml(tok_type, is_afnd=False):
    """
    Exporta la alternativa secundaria ligera (AFD sin qT o AFND de Thompson con layout limpio).
    Aplica siempre la codificación `[[-[]` exclusivamente sobre el literal `'['` (ASCII 91)
    para que ninguna ruta entregue archivos incompatibles con JFLAP 7.1 (2018).
    """
    if tok_type not in TOKENS_ORDER:
        raise ValueError(f"Categoría de token no válida: {tok_type!r}")

    afd_model, afnd_model, _ = get_formal_automaton_pair(tok_type)
    er_formal = TOKEN_FORMAL_REGEX_AST_SPECS.get(tok_type, "")

    if is_afnd:
        return export_complete_jff_xml(tok_type, is_afnd=True)

    states = copy.deepcopy(afd_model.lightweight_states)
    edges = copy.deepcopy(afd_model.lightweight_atomic_transitions)
    bracket_note = " | literal '[' codificado como '[[-[]' para JFLAP 7.1" if tok_type == "STRING" else ""
    mode_desc = (
        f"AFD Ligero alternativo (sin qT, rechazo implícito equivalente) para {tok_type} | "
        f"ER={er_formal} | |Q_activos|={len(states)}, |δ_prod|={len(edges)}{bracket_note}"
    )
    coords = compute_clean_jflap_coordinates(states, edges)
    return _serialize_jff_xml(states, edges, mode_desc, coords)


def build_multiple_run_input_txt(tok_type):
    """Genera el texto (una cadena por línea) listo para Input -> Multiple Run -> Load Inputs en JFLAP."""
    spec = JFLAP_VERIFICATION_CORPUS[tok_type]
    return "\n".join(spec["accept"] + spec["reject"]) + "\n"


def build_verification_matrix_txt():
    """Genera la matriz legible de cadenas esperadas (Accept / Reject) para verificar en JFLAP 7.1 oficial."""
    lines = [
        "================================================================================",
        "  MATRIZ DE PRUEBAS DE ACEPTACIÓN Y RECHAZO — JFLAP 7.1 ESTÁNDAR (MULTIPLE RUN) ",
        "================================================================================",
        "Instrucciones en JFLAP 7.1:",
        "  1. Abrir el archivo .jff deseado (AFD_<TOKEN>.jff completo con qT o AFND_<TOKEN>.jff).",
        "  2. Menú Input -> Multiple Run -> Load Inputs -> elegir pruebas_multiple_run/TEST_<TOKEN>.txt.",
        "  3. Presionar 'Run Inputs' y contrastar cada fila contra el resultado esperado debajo.",
        "",
        "NOTAS TÉCNICAS IMPORTANTES:",
        "  - Todos los AFD completos conservan exactamente su estado trampa qT y función de transición total:",
        "    * 9 tokens sobre Σ_ASCII (33..126, 94 símbolos): |δ| = |Q| × 94.",
        "    * STRING sobre Σ_STRING (32..126, 95 símbolos, incluye ' '): |δ| = 5 × 95 = 475.",
        "      En AFD_STRING, el espacio ' ' permanece en q1 dentro de comillas y transita a qT",
        "      desde q0, q2, q3 y qT (se incluyen casos de rechazo con espacio externo en TEST_STRING.txt).",
        "  - En la serialización XML, únicamente la transición del carácter literal '[' (ASCII 91) se",
        "    codifica como <read>[[-[]</read> para evitar StringIndexOutOfBoundsException en JFLAP 7.1 (2018).",
        "  - AFND_STRING.jff es un AFND-ε basado en Thompson con adaptación de compatibilidad JFLAP 7.1",
        "    (no construcción Thompson estricta): conserva los 11 estados, las 8 transiciones ε y la arista",
        "    q4--[[-[]-->q7, añadiendo exactamente 3 aristas ε-equivalentes q4--[[-[]-->{q4, q5, q3} en",
        "    ε-clausura(q7) (115 transiciones totales) para compensar la omisión de ClosureTaker.getClosure",
        "    en FSAStepWithClosureSimulator de JFLAP 7.1 estándar.",
        "  - Las pruebas automatizadas en Python verifican equivalencia formal pero NO sustituyen la",
        "    comprobación manual directa de estos archivos en tu instalación local de JFLAP 7.1 estándar.",
        "",
    ]
    for tok in TOKENS_ORDER:
        spec = JFLAP_VERIFICATION_CORPUS[tok]
        lines.append(f"--- TOKEN: {tok} (archivo: pruebas_multiple_run/TEST_{tok}.txt) ---")
        for w in spec["accept"]:
            note = ""
            if tok == "TIMESTAMP" and w == "2027-02-29T12:35:42":
                note = "  [Nota: válido léxicamente en AFD/AFND; rechazado en fase semántica]"
            elif tok == "IP" and w in ("192.168.001.10", "192.168.256.10"):
                note = "  [Nota: válido léxicamente en AFD/AFND; rechazado en fase semántica]"
            lines.append(f"  [Accept] {w}{note}")
        for w in spec["reject"]:
            lines.append(f"  [Reject] {w}")
        lines.append("")
    return "\n".join(lines)


def build_readme_complete_afd_txt():
    """Guía del paquete separado de verificación manual para los 10 AFD completos con qT."""
    return "\n".join([
        "SOC ANALYZER — PAQUETE DE VALIDACIÓN MANUAL: 10 AFD COMPLETOS CON qT (JFLAP 7.1)",
        "================================================================================",
        "",
        "Contenido del paquete:",
        "  1. afd_completos_qT/AFD_<TOKEN>.jff  (10 AFD completos con estado trampa qT,",
        "                                        función de transición total y '[[-[]' para literal '[')",
        "  2. afnd_string/AFND_STRING.jff       (AFND-ε basado en Thompson con adaptación de compatibilidad",
        "                                        JFLAP 7.1 — EXP1: 11 estados, 8 ε y 115 transiciones =",
        "                                        112 Thompson + q4 --'[[-[]'--> {q4, q5, q3} en ε-clausura(q7))",
        "  3. pruebas_multiple_run/TEST_<TOKEN>.txt y MATRIZ_VERIFICACION_JFLAP71.txt",
        "",
        "Verificaciones estructurales:",
        "  - AFD_STRING.jff: 5 estados (q0, q1, q2, q3, qT) y exactamente 475 transiciones (5 × 95)",
        "    sobre Σ_STRING = ASCII 32..126 (incluye 4 aristas de espacio ' ' hacia qT y q1 --' '--> q1).",
        "  - AFND_STRING.jff: 11 estados (q0..q10), 8 transiciones ε (ε ∉ Σ) y 115 transiciones",
        "    (no Thompson estricto; el motor interno conserva las 112 transiciones Thompson estrictas).",
        "  - Los otros 9 AFD completos: exactamente |Q| × 94 transiciones sobre Σ_ASCII (33..126).",
        "  - Únicamente la etiqueta <read>[</read> (ASCII 91) se serializa como <read>[[-[]</read>.",
        "",
        "IMPORTANTE:",
        "  - La compatibilidad definitiva de los 10 AFD completos con qT y de AFND_STRING en JFLAP 7.1",
        "    estándar debe confirmarse ejecutando manualmente Multiple Run y Step by State en JFLAP.",
        "",
    ])


def build_complete_jff_zip_bytes():
    """Construye en memoria el ZIP completo principal (10 AFD completos con qT + 10 AFND de Thompson)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for tok in TOKENS_ORDER:
            zf.writestr(f"AFD_{tok}.jff", export_complete_jff_xml(tok, is_afnd=False).encode("utf-8"))
            zf.writestr(f"AFND_{tok}.jff", export_complete_jff_xml(tok, is_afnd=True).encode("utf-8"))
    return buf.getvalue()


def build_complete_afd_verification_zip_bytes():
    """
    Construye en memoria el ZIP separado para validación manual en JFLAP 7.1 estándar:
      - Los 10 AFD completos con qT corregidos (`afd_completos_qT/`),
      - `AFND_STRING.jff` corregido (`afnd_string/`),
      - Los 10 archivos `Multiple Run` + matriz esperada + guía técnica.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for tok in TOKENS_ORDER:
            afd_xml = export_complete_jff_xml(tok, is_afnd=False)
            zf.writestr(f"afd_completos_qT/AFD_{tok}.jff", afd_xml.encode("utf-8"))
            zf.writestr(
                f"pruebas_multiple_run/TEST_{tok}.txt",
                build_multiple_run_input_txt(tok).encode("utf-8"),
            )
        zf.writestr(
            "afnd_string/AFND_STRING.jff",
            export_complete_jff_xml("STRING", is_afnd=True).encode("utf-8"),
        )
        zf.writestr(
            "pruebas_multiple_run/MATRIZ_VERIFICACION_JFLAP71.txt",
            build_verification_matrix_txt().encode("utf-8"),
        )
        zf.writestr(
            "LEEME_VALIDACION_AFD_COMPLETOS_JFLAP71.txt",
            build_readme_complete_afd_txt().encode("utf-8"),
        )
    return buf.getvalue()


def build_readme_jflap_txt():
    """Guía del paquete alternativo ligero (sin qT)."""
    return "\n".join([
        "SOC ANALYZER — PAQUETE ALTERNATIVO LIGERO (SIN qT) PARA JFLAP 7.1",
        "=================================================================",
        "",
        "Nota: la descarga principal de SOC Analyzer son los 10 AFD completos con estado trampa qT",
        "disponibles en SOC_JFF_COMPLETOS.zip. Este paquete conserva la alternativa ligera sin qT.",
        "",
        "Contenido:",
        "  1. afd_ligeros/AFD_<TOKEN>_ligero.jff  (10 AFD deterministas sin qT; STRING usa '[[-[]' para '[')",
        "  2. afnd_thompson/AFND_<TOKEN>.jff      (10 AFND de Thompson; AFND_STRING usa '[[-[]' para '[')",
        "  3. pruebas_multiple_run/TEST_<TOKEN>.txt y MATRIZ_VERIFICACION_JFLAP71.txt",
        "",
    ])


def build_lightweight_jff_zip_bytes():
    """Construye en memoria el ZIP alternativo ligero (sin qT) con codificación compatible en STRING."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for tok in TOKENS_ORDER:
            afd_xml = export_official_jflap_xml(tok, is_afnd=False)
            afnd_xml = export_official_jflap_xml(tok, is_afnd=True)
            zf.writestr(f"afd_ligeros/AFD_{tok}_ligero.jff", afd_xml.encode("utf-8"))
            zf.writestr(f"afnd_thompson/AFND_{tok}.jff", afnd_xml.encode("utf-8"))
            zf.writestr(
                f"pruebas_multiple_run/TEST_{tok}.txt",
                build_multiple_run_input_txt(tok).encode("utf-8"),
            )
        zf.writestr(
            "pruebas_multiple_run/MATRIZ_VERIFICACION_JFLAP71.txt",
            build_verification_matrix_txt().encode("utf-8"),
        )
        zf.writestr("LEEME_PRUEBA_JFLAP71.txt", build_readme_jflap_txt().encode("utf-8"))

    return buf.getvalue()
