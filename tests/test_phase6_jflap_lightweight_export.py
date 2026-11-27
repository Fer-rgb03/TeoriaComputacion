"""
Pruebas de aceptación para la estrategia definitiva de exportación JFLAP 7.1 (AFD completos con qT).

Verifica:
  1. Codificación/decodificación estricta de '[[-[]' como el único carácter literal '[' (ASCII 91).
  2. Integridad exacta triple-a-triple (from, symbol, to) de los 10 AFD completos con qT en
     app/views/static/jff_completos/ (incluyendo 5 × 95 = 475 transiciones en AFD_STRING.jff).
  3. Integridad exacta triple-a-triple de los 10 AFND de Thompson (ε ∉ Σ; 1 '[[-[]' en AFND_STRING).
  4. Coherencia exacta entre las quíntuplas web, la tabla formal δ y los archivos JFF completos.
  5. Equivalencia formal sobre los 95 caracteres ASCII (32..126) entre AFD completo, AFND Thompson
     y alternativa ligera sin qT, más coincidencia 100% sobre JFLAP_VERIFICATION_CORPUS.
  6. Distribución visual limpia sin superposiciones (>= 95 px) en los archivos regenerados y ligeros.
  7. Todos los enlaces y descargas HTTP (individuales y ZIP) entregan 0 ocurrencias de <read>[</read>,
     ZIPs válidos y sin mutar archivos en disco.
  8. Equivalencia E2E entre el simulador web (POST / -> #soc-dynamic-tokens-data) y los archivos
     .jff completos descargados vía HTTP (veredicto y secuencia exacta de estados).
"""

from collections import Counter, deque
import hashlib
import io
import json
import math
import os
import re
import unittest
import xml.etree.ElementTree as ET
import zipfile

from app import create_app
from app.patterns.singleton.grammar_singleton import GrammarSingleton
from app.services.automata_engine import (
    SIGMA_ASCII,
    parse_jff_xml_to_automaton,
    validate_jff_xml_ten_requirements,
)
from app.services.jflap_official_exporter import (
    AFND_STRING_JFLAP71_COMPAT_ORIGIN,
    AFND_STRING_JFLAP71_COMPAT_TARGETS,
    JFLAP_LITERAL_LBRACKET_ENCODED,
    JFLAP_VERIFICATION_CORPUS,
    SIGMA_STRING_95,
    TOKENS_ORDER,
    build_complete_afd_verification_zip_bytes,
    build_complete_dfa_atomic_transitions,
    build_jflap71_compatible_afnd_transitions,
    decode_jflap_read_symbol,
    encode_jflap_read_symbol,
    export_official_jflap_xml,
)
from app.services.jflap_service import (
    build_jflap_models_for_token,
    get_formal_automaton_pair,
)

SIGMA_95 = [chr(c) for c in range(32, 127)]
STATIC_COMPLETE_DIR = os.path.join("app", "views", "static", "jff_completos")


def _sha256_file(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def _read_text_file(path):
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def _parse_jff_structured(xml_str):
    root = ET.fromstring(xml_str)
    aut = root.find("automaton")
    id_to_name = {}
    coords = {}
    states_list = []
    initials = []
    finals = set()

    for st in aut.findall("state"):
        sid = st.attrib["id"]
        sname = st.attrib["name"]
        id_to_name[sid] = sname
        coords[sname] = (float(st.find("x").text), float(st.find("y").text))
        is_init = st.find("initial") is not None
        is_fin = st.find("final") is not None
        states_list.append((sname, is_init, is_fin))
        if is_init:
            initials.append(sname)
        if is_fin:
            finals.add(sname)

    raw_transitions = []
    decoded_transitions = []
    for tr in aut.findall("transition"):
        u = id_to_name[tr.find("from").text.strip()]
        v = id_to_name[tr.find("to").text.strip()]
        r_el = tr.find("read")
        raw_sym = "" if (r_el is None or r_el.text is None) else r_el.text
        dec_sym = decode_jflap_read_symbol(raw_sym)
        raw_transitions.append((u, raw_sym, v))
        decoded_transitions.append((u, dec_sym, v))

    return {
        "states_list": states_list,
        "state_names": [s[0] for s in states_list],
        "coords": coords,
        "initials": initials,
        "finals": finals,
        "raw_transitions": raw_transitions,
        "decoded_transitions": decoded_transitions,
    }


def _simulate_jff_decoded(xml_str, word):
    """
    Simula un archivo .jff interpretando únicamente '[[-[]' como el símbolo literal '['
    (1 carácter) mediante decode_jflap_read_symbol. Devuelve (accepted, afd_trace_or_none).
    """
    g = _parse_jff_structured(xml_str)
    eps_map = {}
    mv_map = {}
    has_eps = False
    is_det = len(g["initials"]) == 1

    for u, sym, v in g["decoded_transitions"]:
        if sym == "":
            has_eps = True
            eps_map.setdefault(u, []).append(v)
        else:
            self_list = mv_map.setdefault((u, sym), [])
            self_list.append(v)
            if len(self_list) > 1:
                is_det = False

    if is_det and not has_eps:
        curr = g["initials"][0]
        trace = [curr]
        for ch in word:
            targets = mv_map.get((curr, ch))
            if not targets:
                return False, trace
            curr = targets[0]
            trace.append(curr)
        return (curr in g["finals"]), trace

    def closure(st_set):
        c = set(st_set)
        stack = list(st_set)
        while stack:
            u = stack.pop()
            for v in eps_map.get(u, ()):
                if v not in c:
                    c.add(v)
                    stack.append(v)
        return frozenset(c)

    curr_set = closure(g["initials"])
    for ch in word:
        nxt = set()
        for u in curr_set:
            for v in mv_map.get((u, ch), ()):
                nxt.add(v)
        curr_set = closure(nxt)
        if not curr_set:
            return False, None
    return bool(curr_set & g["finals"]), None


def _prove_xml_equivalence_sigma95(xml_a, xml_b):
    """
    Demostración formal por producto de autómatas sobre los 95 caracteres ASCII (32..126),
    decodificando únicamente '[[-[]' como el símbolo literal '[' (1 carácter).
    """
    ga = _parse_jff_structured(xml_a)
    gb = _parse_jff_structured(xml_b)

    def build_tables(g):
        eps = {}
        mv = {}
        for u, sym, v in g["decoded_transitions"]:
            if sym == "":
                eps.setdefault(u, []).append(v)
            else:
                mv.setdefault((u, sym), []).append(v)
        return eps, mv

    eps_a, mv_a = build_tables(ga)
    eps_b, mv_b = build_tables(gb)

    def clos(st_set, eps_map):
        c = set(st_set)
        stack = list(st_set)
        while stack:
            u = stack.pop()
            for v in eps_map.get(u, ()):
                if v not in c:
                    c.add(v)
                    stack.append(v)
        return frozenset(c)

    def step(st_set, ch, mv_map, eps_map):
        nxt = set()
        for u in st_set:
            for v in mv_map.get((u, ch), ()):
                nxt.add(v)
        return clos(nxt, eps_map) if nxt else frozenset()

    sa = clos(ga["initials"], eps_a)
    sb = clos(gb["initials"], eps_b)
    q = deque([(sa, sb, "")])
    visited = {(sa, sb)}

    while q:
        ca, cb, word = q.popleft()
        if bool(ca & ga["finals"]) != bool(cb & gb["finals"]):
            return False, word
        for ch in SIGMA_95:
            na = step(ca, ch, mv_a, eps_a)
            nb = step(cb, ch, mv_b, eps_b)
            if (na, nb) not in visited:
                visited.add((na, nb))
                q.append((na, nb, word + ch))
    return True, None


class TestPhase6JFLAPCompleteAndLightweightExport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.grammar = GrammarSingleton()

    def test_01_bracket_encoding_and_decoding_is_strictly_single_literal_char(self):
        self.assertEqual(encode_jflap_read_symbol("["), JFLAP_LITERAL_LBRACKET_ENCODED)
        decoded = decode_jflap_read_symbol(JFLAP_LITERAL_LBRACKET_ENCODED)
        self.assertEqual(decoded, "[")
        self.assertEqual(len(decoded), 1)
        self.assertEqual(ord(decoded), 91)

        # Ningún otro símbolo ASCII 32..126 ni epsilon se modifica
        for ch in SIGMA_95 + [""]:
            if ch == "[":
                continue
            self.assertEqual(encode_jflap_read_symbol(ch), ch)
            self.assertEqual(decode_jflap_read_symbol(ch), ch)

    def test_02_complete_afds_static_match_exact_triples_quintuple_and_475_string_transitions(self):
        for tok in TOKENS_ORDER:
            afd_model, _, _ = get_formal_automaton_pair(tok)
            xml_path = os.path.join(STATIC_COMPLETE_DIR, f"AFD_{tok}.jff")
            xml_txt = _read_text_file(xml_path)

            # Cero etiquetas incompatibles <read>[</read> y cero epsilon <read/>
            self.assertEqual(xml_txt.count("<read>[</read>"), 0, f"AFD_{tok}.jff contiene <read>[</read>")
            self.assertEqual(xml_txt.count("<read/>"), 0, f"AFD_{tok}.jff contiene transiciones ε")

            g = _parse_jff_structured(xml_txt)
            expected_states = [
                (s["id"], bool(s.get("initial")), bool(s.get("final") and not s.get("trap") and s["id"] != "qT"))
                for s in afd_model.states
            ]
            self.assertEqual(g["states_list"], expected_states, f"Estados distintos en AFD_{tok}.jff")
            self.assertEqual(g["initials"], ["q0"])
            self.assertEqual(g["finals"], set(afd_model.final_states))
            self.assertIn("qT", g["state_names"])
            self.assertEqual(
                xml_txt.count(f"<read>{JFLAP_LITERAL_LBRACKET_ENCODED}</read>"),
                len(expected_states),
                f"AFD_{tok}.jff debe tener exactamente |Q| etiquetas '[[-[]'",
            )

            # Verificar determinismo total sobre el alfabeto correspondiente
            expected_alphabet = set(SIGMA_STRING_95 if tok == "STRING" else SIGMA_ASCII)
            seen_pairs = set()
            by_origin = {s: set() for s in g["state_names"]}
            for u, sym, v in g["decoded_transitions"]:
                self.assertEqual(len(sym), 1, f"AFD_{tok}.jff símbolo decodificado no atómico: {sym!r}")
                self.assertNotIn((u, sym), seen_pairs, f"AFD_{tok}.jff no determinista en ({u}, {sym!r})")
                seen_pairs.add((u, sym))
                by_origin[u].add(sym)

            for sid in g["state_names"]:
                self.assertEqual(
                    by_origin[sid],
                    expected_alphabet,
                    f"AFD_{tok}.jff no es función total en estado {sid}",
                )

            # Verificación triple-a-triple exacta (from, symbol, to)
            decoded_counter = Counter(g["decoded_transitions"])
            if tok == "STRING":
                self.assertEqual(len(g["state_names"]), 5)
                self.assertEqual(len(g["decoded_transitions"]), 475)
                self.assertEqual(xml_txt.count("<read> </read>"), 5)

                # Verificar las 5 transiciones exactas de espacio y las 5 de '['
                expected_space_triples = {
                    ("q0", " ", "qT"),
                    ("q1", " ", "q1"),
                    ("q2", " ", "qT"),
                    ("q3", " ", "qT"),
                    ("qT", " ", "qT"),
                }
                actual_space_triples = {t for t in g["decoded_transitions"] if t[1] == " "}
                self.assertEqual(actual_space_triples, expected_space_triples)

                expected_bracket_triples = {
                    ("q0", "[", "qT"),
                    ("q1", "[", "q1"),
                    ("q2", "[", "qT"),
                    ("q3", "[", "qT"),
                    ("qT", "[", "qT"),
                }
                actual_bracket_triples = {t for t in g["decoded_transitions"] if t[1] == "["}
                self.assertEqual(actual_bracket_triples, expected_bracket_triples)

                _, full_edges, _ = build_complete_dfa_atomic_transitions("STRING")
                expected_counter = Counter((e["from"], e["read"], e["to"]) for e in full_edges)
                self.assertEqual(decoded_counter, expected_counter)

                # Coherencia con las 470 transiciones no-espacio de afd_model + (q1,' ')→q1
                model_non_space = Counter(
                    (e["from"], e["read"], e["to"])
                    for e in afd_model.atomic_transitions
                    if e["read"] != " "
                )
                jff_non_space = Counter(t for t in g["decoded_transitions"] if t[1] != " ")
                self.assertEqual(jff_non_space, model_non_space)
            else:
                self.assertEqual(len(g["decoded_transitions"]), len(expected_states) * 94)
                model_counter = Counter(
                    (e["from"], e["read"], e["to"]) for e in afd_model.atomic_transitions
                )
                self.assertEqual(
                    decoded_counter,
                    model_counter,
                    f"AFD_{tok}.jff difiere triple-a-triple respecto a afd_model.atomic_transitions",
                )

    def test_03_complete_afnds_static_match_exact_thompson_triples_and_eps_not_in_sigma(self):
        base_tokens = {"LBRACE", "RBRACE", "COLON", "COMMA"}
        for tok in TOKENS_ORDER:
            _, afnd_model, _ = get_formal_automaton_pair(tok)
            xml_path = os.path.join(STATIC_COMPLETE_DIR, f"AFND_{tok}.jff")
            xml_txt = _read_text_file(xml_path)

            self.assertEqual(xml_txt.count("<read>[</read>"), 0, f"AFND_{tok}.jff contiene <read>[</read>")

            g = _parse_jff_structured(xml_txt)
            self.assertEqual(len(g["initials"]), 1)
            self.assertEqual(len(g["finals"]), 1)
            expected_states = [
                (s["id"], bool(s.get("initial")), bool(s.get("final")))
                for s in afnd_model.states
            ]
            self.assertEqual(g["states_list"], expected_states, f"Estados distintos en AFND_{tok}.jff")

            eps_count = sum(1 for _, sym, _ in g["decoded_transitions"] if sym == "")
            if tok in base_tokens:
                self.assertEqual(eps_count, 0)
            else:
                self.assertGreater(eps_count, 0, f"AFND_{tok}.jff debe conservar transiciones ε de Thompson")

            if tok == "STRING":
                # Motor conserva Thompson estricto (112 trans.); JFF exportado aplica EXP1 (115 trans.)
                self.assertEqual(len(afnd_model.atomic_transitions), 112)
                self.assertEqual(len(g["decoded_transitions"]), 115)
                self.assertEqual(eps_count, 8)
                self.assertEqual(xml_txt.count(f"<read>{JFLAP_LITERAL_LBRACKET_ENCODED}</read>"), 4)
                self.assertEqual(xml_txt.count("<read> </read>"), 1)
                self.assertIn("no Thompson estricto", xml_txt)

                expected_counter = Counter(
                    (e["from"], e["read"], e["to"]) for e in afnd_model.atomic_transitions
                )
                for tgt in AFND_STRING_JFLAP71_COMPAT_TARGETS:
                    expected_counter[(AFND_STRING_JFLAP71_COMPAT_ORIGIN, "[", tgt)] += 1

                decoded_counter = Counter(g["decoded_transitions"])
                self.assertEqual(decoded_counter, expected_counter)

                _, compat_edges = build_jflap71_compatible_afnd_transitions("STRING")
                self.assertEqual(
                    decoded_counter,
                    Counter((e["from"], e["read"], e["to"]) for e in compat_edges),
                )
            else:
                self.assertEqual(xml_txt.count(f"<read>{JFLAP_LITERAL_LBRACKET_ENCODED}</read>"), 0)
                model_counter = Counter(
                    (e["from"], e["read"], e["to"]) for e in afnd_model.atomic_transitions
                )
                decoded_counter = Counter(g["decoded_transitions"])
                self.assertEqual(
                    decoded_counter,
                    model_counter,
                    f"AFND_{tok}.jff difiere triple-a-triple respecto a afnd_model.atomic_transitions",
                )

    def test_04_quintuples_and_formal_table_coherence_sigma_without_epsilon_and_string_475(self):
        for tok in TOKENS_ORDER:
            afd_svg, afnd_svg, _, q_afd, q_afnd = build_jflap_models_for_token(tok)
            xml_txt = _read_text_file(os.path.join(STATIC_COMPLETE_DIR, f"AFD_{tok}.jff"))
            g = _parse_jff_structured(xml_txt)

            # Corrección obligatoria 1: ε NO pertenece a Σ en ningún AFND-ε
            self.assertNotIn("ε", q_afnd["Sigma"], f"AFND {tok}: ε no debe incluirse en Σ ({q_afnd['Sigma']})")
            self.assertIn("∪ {ε}", q_afnd["delta"], f"AFND {tok}: δ' debe declarar dominio con ∪ {{ε}}")

            # Coherencia estructural Q, q_ini, F entre quíntupla web y AFD completo JFF
            self.assertEqual(q_afd["q_ini"], g["initials"][0])
            q_set = {s.strip() for s in q_afd["Q"].strip("{}").split(",") if s.strip()}
            f_set = {s.strip() for s in q_afd["F"].strip("{}").split(",") if s.strip()}
            self.assertEqual(q_set, set(g["state_names"]))
            self.assertEqual(f_set, g["finals"])

            if tok == "STRING":
                # Corrección obligatoria 2: Σ_STRING (95 símbolos) y tabla formal coherente con 475
                self.assertIn("Σ_STRING", q_afd["Sigma"])
                self.assertIn("32..126", q_afd["Sigma"])
                self.assertIn("95 símbolos", q_afd["Sigma"])
                self.assertIn("Σ_STRING", q_afnd["Sigma"])
                self.assertIn("95 símbolos", q_afnd["Sigma"])
                self.assertIn("Σ_STRING", q_afd["delta"])
                self.assertIn("(Σ_STRING ∪ {ε})", q_afnd["delta"])
                self.assertIn("5 × 95 = 475", afd_svg)
                self.assertIn("δ(q1, ' ') = q1", afd_svg)

                # Adaptación EXP1 documentada en quíntupla y tabla formal de AFND_STRING
                self.assertIn("115 trans.", q_afnd["delta"])
                self.assertIn("{q7, q4, q5, q3}", q_afnd["delta"])
                self.assertIn("export_compat_note", q_afnd)
                self.assertIn("no Thompson estricto", afnd_svg)
                self.assertIn("{q7, q4, q5, q3}", afnd_svg)
                self.assertIn("115 transiciones", afnd_svg)
            else:
                self.assertIn("33..126", q_afd["Sigma"])
                self.assertIn("94 símbolos", q_afd["Sigma"])
                self.assertIn("33..126", q_afnd["Sigma"])
                self.assertIn("94 símbolos", q_afnd["Sigma"])

    def test_05_formal_equivalence_over_95_ascii_chars_across_complete_afd_afnd_and_lightweight(self):
        for tok in TOKENS_ORDER:
            xml_full_afd = _read_text_file(os.path.join(STATIC_COMPLETE_DIR, f"AFD_{tok}.jff"))
            xml_full_afnd = _read_text_file(os.path.join(STATIC_COMPLETE_DIR, f"AFND_{tok}.jff"))
            xml_light_afd = export_official_jflap_xml(tok, is_afnd=False)

            # Verificar alternativa ligera sin qT, sin ε, sin <read>[</read>
            self.assertEqual(xml_light_afd.count("<read>[</read>"), 0)
            self.assertEqual(xml_light_afd.count("<read/>"), 0)
            self.assertNotIn('name="qT"', xml_light_afd)
            if tok != "STRING":
                val = validate_jff_xml_ten_requirements(xml_light_afd, is_afnd=False, require_complete_dfa=False)
                self.assertTrue(val["valid"], f"AFD ligero {tok} inválido: {val['errors']}")
            else:
                states_l, trans_l = parse_jff_xml_to_automaton(xml_light_afd)
                self.assertNotIn("qT", [s["id"] for s in states_l])
                self.assertTrue(all(t["label"] != "ε" for t in trans_l))

            ok1, w1 = _prove_xml_equivalence_sigma95(xml_full_afd, xml_full_afnd)
            self.assertTrue(ok1, f"{tok}: AFD completo != AFND Thompson (testigo={w1!r})")

            ok2, w2 = _prove_xml_equivalence_sigma95(xml_full_afd, xml_light_afd)
            self.assertTrue(ok2, f"{tok}: AFD completo != AFD ligero (testigo={w2!r})")

    def test_06_verification_corpus_matches_regex_models_complete_jff_and_lightweight_jff(self):
        for tok in TOKENS_ORDER:
            spec = JFLAP_VERIFICATION_CORPUS[tok]
            afd_m, afnd_m, _ = get_formal_automaton_pair(tok)
            xml_full_afd = _read_text_file(os.path.join(STATIC_COMPLETE_DIR, f"AFD_{tok}.jff"))
            xml_full_afnd = _read_text_file(os.path.join(STATIC_COMPLETE_DIR, f"AFND_{tok}.jff"))
            xml_light_afd = export_official_jflap_xml(tok, is_afnd=False)
            regex_compiled = re.compile(r"^(?:" + self.grammar.TOKEN_METADATA[tok]["regex"] + r")$", re.ASCII)

            for w in spec["accept"]:
                self.assertTrue(bool(regex_compiled.match(w)), f"{tok}: regex rechazó {w!r}")
                self.assertTrue(afd_m.simulate(w)["accepted"], f"{tok}: AFD interno rechazó {w!r}")
                self.assertTrue(afnd_m.simulate(w)["accepted"], f"{tok}: AFND interno rechazó {w!r}")
                self.assertTrue(_simulate_jff_decoded(xml_full_afd, w)[0], f"{tok}: AFD completo JFF rechazó {w!r}")
                self.assertTrue(_simulate_jff_decoded(xml_full_afnd, w)[0], f"{tok}: AFND JFF rechazó {w!r}")
                self.assertTrue(_simulate_jff_decoded(xml_light_afd, w)[0], f"{tok}: AFD ligero JFF rechazó {w!r}")

            for w in spec["reject"]:
                self.assertFalse(bool(regex_compiled.match(w)), f"{tok}: regex aceptó {w!r}")
                self.assertFalse(afd_m.simulate(w)["accepted"], f"{tok}: AFD interno aceptó {w!r}")
                self.assertFalse(afnd_m.simulate(w)["accepted"], f"{tok}: AFND interno aceptó {w!r}")
                self.assertFalse(_simulate_jff_decoded(xml_full_afd, w)[0], f"{tok}: AFD completo JFF aceptó {w!r}")
                self.assertFalse(_simulate_jff_decoded(xml_full_afnd, w)[0], f"{tok}: AFND JFF aceptó {w!r}")
                self.assertFalse(_simulate_jff_decoded(xml_light_afd, w)[0], f"{tok}: AFD ligero JFF aceptó {w!r}")

        # Comprobación explícita de las transiciones hacia qT con espacio externo en AFD_STRING.jff
        xml_str = _read_text_file(os.path.join(STATIC_COMPLETE_DIR, "AFD_STRING.jff"))
        acc1, tr1 = _simulate_jff_decoded(xml_str, ' "admin"')
        self.assertFalse(acc1)
        self.assertEqual(tr1[:2], ["q0", "qT"])
        self.assertEqual(tr1[-1], "qT")

        acc2, tr2 = _simulate_jff_decoded(xml_str, '"admin" ')
        self.assertFalse(acc2)
        self.assertEqual(tr2[-2:], ["q3", "qT"])

        acc3, tr3 = _simulate_jff_decoded(xml_str, '"a\\ b"')
        self.assertFalse(acc3)
        self.assertEqual(tr3[:5], ["q0", "q1", "q1", "q2", "qT"])

    def test_07_clean_layout_without_overlapping_states_in_regenerated_and_lightweight_exports(self):
        targets = [(f"static_AFD_{tok}", _read_text_file(os.path.join(STATIC_COMPLETE_DIR, f"AFD_{tok}.jff"))) for tok in TOKENS_ORDER]
        targets.append(("static_AFND_STRING", _read_text_file(os.path.join(STATIC_COMPLETE_DIR, "AFND_STRING.jff"))))
        for tok in TOKENS_ORDER:
            targets.append((f"light_AFD_{tok}", export_official_jflap_xml(tok, is_afnd=False)))
            targets.append((f"light_AFND_{tok}", export_official_jflap_xml(tok, is_afnd=True)))

        for label, xml_str in targets:
            g = _parse_jff_structured(xml_str)
            pts = list(g["coords"].items())
            for sname, (x, y) in pts:
                self.assertGreaterEqual(x, 80.0, f"{label} ({sname}): x={x} demasiado cerca del borde")
                self.assertGreaterEqual(y, 80.0, f"{label} ({sname}): y={y} demasiado cerca del borde")
            for i in range(len(pts)):
                for j in range(i + 1, len(pts)):
                    n1, (x1, y1) = pts[i]
                    n2, (x2, y2) = pts[j]
                    dist = math.hypot(x1 - x2, y1 - y2)
                    self.assertGreaterEqual(
                        dist,
                        95.0,
                        f"{label}: estados {n1} y {n2} demasiado cercanos ({dist:.1f} px)",
                    )

    def test_08_http_endpoints_ui_and_zips_have_zero_incompatible_brackets_and_preserve_static_files(self):
        before_hashes = {
            fn: _sha256_file(os.path.join(STATIC_COMPLETE_DIR, fn))
            for fn in sorted(os.listdir(STATIC_COMPLETE_DIR))
            if fn.endswith(".jff")
        }
        self.assertEqual(len(before_hashes), 20)

        with self.app.test_client() as client:
            with client.get("/") as resp_home:
                self.assertEqual(resp_home.status_code, 200)
                html = resp_home.get_data(as_text=True)
            self.assertIn("SOC_JFF_COMPLETOS.zip", html)
            self.assertIn("/descargar/jff-ligero/paquete-zip", html)
            self.assertNotIn("?variante=jflap2018", html)

            for tok in TOKENS_ORDER:
                self.assertIn(f"/static/jff_completos/AFD_{tok}.jff", html)
                self.assertIn(f"/static/jff_completos/AFND_{tok}.jff", html)
                self.assertIn(f"/descargar/jff-ligero/AFD/{tok}", html)
                self.assertIn(f"/descargar/jff-ligero/AFND/{tok}", html)

                # Verificar las 4 descargas HTTP por token (2 completas + 2 ligeras)
                for url in (
                    f"/static/jff_completos/AFD_{tok}.jff",
                    f"/static/jff_completos/AFND_{tok}.jff",
                    f"/descargar/jff-ligero/AFD/{tok}",
                    f"/descargar/jff-ligero/AFND/{tok}",
                ):
                    with client.get(url) as r:
                        self.assertEqual(r.status_code, 200, f"Fallo HTTP en {url}")
                        body = r.get_data(as_text=True)
                    self.assertIn("<type>fa</type>", body)
                    self.assertNotIn("<read>[</read>", body, f"Ruta {url} devolvió <read>[</read> incompatible")

            # Rutas inválidas bloqueadas (404)
            with client.get("/descargar/jff-ligero/AFD/INVALIDO") as r_inv1:
                self.assertEqual(r_inv1.status_code, 404)
            with client.get("/descargar/jff-ligero/OTRO/NUMBER") as r_inv2:
                self.assertEqual(r_inv2.status_code, 404)

            # ZIP completo principal servido vía HTTP
            with client.get("/static/jff_completos/SOC_JFF_COMPLETOS.zip") as r_zip_full:
                self.assertEqual(r_zip_full.status_code, 200)
                zip_full_bytes = r_zip_full.get_data()
            with zipfile.ZipFile(io.BytesIO(zip_full_bytes)) as zf:
                self.assertIsNone(zf.testzip())
                names = set(zf.namelist())
                self.assertEqual(len(names), 20)
                for tok in TOKENS_ORDER:
                    for prefix in ("AFD", "AFND"):
                        fn = f"{prefix}_{tok}.jff"
                        self.assertIn(fn, names)
                        zip_bytes = zf.read(fn)
                        with open(os.path.join(STATIC_COMPLETE_DIR, fn), "rb") as disk_fh:
                            disk_norm = disk_fh.read().decode("utf-8").replace("\r\n", "\n")
                        zip_norm = zip_bytes.decode("utf-8").replace("\r\n", "\n")
                        self.assertEqual(zip_norm, disk_norm, f"ZIP difiere del disco en {fn}")
                        self.assertNotIn("<read>[</read>", zip_norm)

            # ZIP ligero alternativo servido vía HTTP
            with client.get("/descargar/jff-ligero/paquete-zip") as r_zip_light:
                self.assertEqual(r_zip_light.status_code, 200)
                zip_light_bytes = r_zip_light.get_data()
            with zipfile.ZipFile(io.BytesIO(zip_light_bytes)) as zf:
                self.assertIsNone(zf.testzip())
                names = set(zf.namelist())
                for tok in TOKENS_ORDER:
                    self.assertIn(f"afd_ligeros/AFD_{tok}_ligero.jff", names)
                    self.assertIn(f"afnd_thompson/AFND_{tok}.jff", names)
                    self.assertIn(f"pruebas_multiple_run/TEST_{tok}.txt", names)
                for nm in names:
                    if nm.endswith(".jff"):
                        self.assertNotIn("<read>[</read>", zf.read(nm).decode("utf-8"))

        # Verificar también el generador del paquete separado de verificación manual
        verif_bytes = build_complete_afd_verification_zip_bytes()
        with zipfile.ZipFile(io.BytesIO(verif_bytes)) as zf:
            self.assertIsNone(zf.testzip())
            vnames = set(zf.namelist())
            for tok in TOKENS_ORDER:
                self.assertIn(f"afd_completos_qT/AFD_{tok}.jff", vnames)
                self.assertIn(f"pruebas_multiple_run/TEST_{tok}.txt", vnames)
            self.assertIn("afnd_string/AFND_STRING.jff", vnames)
            self.assertIn("pruebas_multiple_run/MATRIZ_VERIFICACION_JFLAP71.txt", vnames)
            self.assertIn("LEEME_VALIDACION_AFD_COMPLETOS_JFLAP71.txt", vnames)
            for nm in vnames:
                if nm.endswith(".jff"):
                    self.assertNotIn("<read>[</read>", zf.read(nm).decode("utf-8"))

        after_hashes = {
            fn: _sha256_file(os.path.join(STATIC_COMPLETE_DIR, fn))
            for fn in sorted(os.listdir(STATIC_COMPLETE_DIR))
            if fn.endswith(".jff")
        }
        self.assertEqual(before_hashes, after_hashes)

    def test_09_e2e_web_simulator_matches_downloaded_complete_jff_verdict_and_state_trace(self):
        logs_input = "\n".join([
            '2026-10-17T08:43:29 192.168.1.10 ERROR LOGIN_FAILED {"user":"hola mundo","attempts":5}',
            '2026-11-26T12:00:00 10.0.0.5 WARNING PORT_SCAN {"user":"clave[0]","attempts":0}',
            '2026-13-17T08:43:29 192.168.1.10.5 ERR _BAD {"user":"ok","attempts":007}',
        ])

        with self.app.test_client() as client:
            with client.post("/", data={"log_input": logs_input}) as resp:
                self.assertEqual(resp.status_code, 200)
                html = resp.get_data(as_text=True)

            m = re.search(
                r'<script id="soc-dynamic-tokens-data" type="application/json">\s*(.*?)\s*</script>',
                html,
                re.S,
            )
            self.assertIsNotNone(m, "No se encontró el bloque JSON #soc-dynamic-tokens-data")
            tokens_payload = json.loads(m.group(1))
            self.assertGreaterEqual(len(tokens_payload), 26)

            # Descargar los JFF completos una vez por categoría vía HTTP
            jff_cache = {}
            for tok in TOKENS_ORDER:
                with client.get(f"/static/jff_completos/AFD_{tok}.jff") as r_afd:
                    self.assertEqual(r_afd.status_code, 200)
                    afd_body = r_afd.get_data(as_text=True)
                with client.get(f"/static/jff_completos/AFND_{tok}.jff") as r_afnd:
                    self.assertEqual(r_afnd.status_code, 200)
                    afnd_body = r_afnd.get_data(as_text=True)
                jff_cache[tok] = (afd_body, afnd_body)

            covered_categories = set()
            for item in tokens_payload:
                cat = item["automaton_category"]
                lex = item["lexeme"]
                covered_categories.add(cat)
                xml_afd, xml_afnd = jff_cache[cat]

                jff_afd_ok, jff_afd_trace = _simulate_jff_decoded(xml_afd, lex)
                jff_afnd_ok, _ = _simulate_jff_decoded(xml_afnd, lex)

                self.assertEqual(
                    item["afd"]["accepted"],
                    jff_afd_ok,
                    f"Veredicto AFD web != JFF completo para {cat} ({lex!r})",
                )
                self.assertEqual(
                    item["afnd"]["accepted"],
                    jff_afnd_ok,
                    f"Veredicto AFND web != JFF completo para {cat} ({lex!r})",
                )

                web_afd_trace = [step["active_state"] for step in item["afd"]["steps"]]
                if web_afd_trace[-1] == "qT":
                    # El simulador web se detiene al ingresar a qT; el AFD total continúa en autobucle qT→qT.
                    self.assertEqual(
                        jff_afd_trace[: len(web_afd_trace)],
                        web_afd_trace,
                        f"Prefijo hasta qT difiere para {cat} ({lex!r})",
                    )
                    self.assertTrue(
                        all(st == "qT" for st in jff_afd_trace[len(web_afd_trace) :]),
                        f"JFF completo salió de qT para {cat} ({lex!r}): {jff_afd_trace}",
                    )
                else:
                    self.assertEqual(
                        web_afd_trace,
                        jff_afd_trace,
                        f"Traza de estados AFD web != JFF completo para {cat} ({lex!r})",
                    )

            # Verificar que se cubrieron las 10 categorías léxicas en el flujo E2E
            self.assertEqual(covered_categories, set(TOKENS_ORDER))


if __name__ == "__main__":
    unittest.main()
