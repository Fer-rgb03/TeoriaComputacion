"""
Pruebas automatizadas de Fase 2: Gramática Formal G = (V, T, P, S) y Derivaciones por la Izquierda.

Verifica:
  1. Reutilización estricta de `laboratorio_sintactico/gramatica.py` como fuente de verdad (V, T, P1..P8, S)
     y clasificación Tipo 2 (GLC / Chomsky).
  2. Derivaciones por la izquierda exactas para:
     - Registro válido con un solo campo (P1, P2, P3, P5, P6),
     - Registro válido con múltiples campos (P4 recursiva a la derecha + P3 + P6/P7),
     - Registros válidos con objetos JSON anidados a 1 y 2 niveles (P8: VALUE → PAYLOAD).
  3. Verificación matemática paso a paso de que cada sustitución reemplaza el no terminal más
     a la izquierda y que la frontera terminal coincide 1:1 con los tokens del log analizado.
  4. Diferenciación rigurosa entre error léxico, error sintáctico y error semántico/seguridad,
     sin generar derivaciones falsas en entradas léxica o sintácticamente inválidas.
  5. Renderizado HTML en la Pestaña 4 (#tab-arboles-gen) preservando los árboles sintáctico
     y semántico, la traza PDA y las demás pestañas sin alteración.
"""

import unittest

from app import create_app
from app.services.analyzer_service import analyze_logs_input, analyze_single_log
from app.services.grammar_derivation_service import (
    TERMINALES_SET,
    VARIABLES_SET,
    get_formal_grammar_spec,
)
from laboratorio_sintactico.gramatica import (
    PRODUCCIONES,
    SIMBOLO_INICIAL,
    TERMINALES,
    VARIABLES,
    contrato_gramatical,
)


def _assert_valid_leftmost_derivation(tc, res):
    deriv = res["leftmost_derivation"]
    tc.assertTrue(deriv["available"])
    tc.assertTrue(deriv["syntactically_valid"])
    tc.assertEqual(deriv["initial_form"], "S")
    tc.assertGreater(deriv["total_steps"], 0)
    tc.assertEqual(deriv["total_steps"], len(deriv["steps"]))
    tc.assertTrue(deriv["terminal_yield_matches_tokens"])

    # Verificar el invariante formal de derivación por la izquierda en cada paso
    current_form = ["S"]
    for idx, step in enumerate(deriv["steps"], start=1):
        tc.assertEqual(step["step"], idx)
        tc.assertEqual(step["sentential_before"], " ".join(current_form))

        leftmost_idx = next(i for i, sym in enumerate(current_form) if sym in VARIABLES_SET)
        tc.assertEqual(step["replaced_index"], leftmost_idx)
        tc.assertEqual(step["replaced_symbol"], current_form[leftmost_idx])
        tc.assertEqual(step["lhs"], current_form[leftmost_idx])
        tc.assertIn((step["lhs"], step["rhs"]), PRODUCCIONES)

        rhs_syms = step["rhs"].split()
        current_form = current_form[:leftmost_idx] + rhs_syms + current_form[leftmost_idx + 1 :]
        tc.assertEqual(step["sentential_after"], " ".join(current_form))

    # Ningún no terminal restante y coincidencia exacta 1:1 con los tokens del log
    tc.assertTrue(all(sym in TERMINALES_SET for sym in current_form))
    tc.assertEqual(deriv["final_terminal_sequence"], current_form)
    tc.assertEqual(current_form, [t["type"] for t in res["tokens"]])
    tc.assertEqual([p["lexeme"] for p in deriv["lexeme_pairs"]], [t["value"] for t in res["tokens"]])


class TestPhase7FormalGrammarAndDerivations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.app.config["TESTING"] = True

    def test_01_formal_grammar_reuses_laboratorio_sintactico_source_of_truth_and_chomsky_type2(self):
        spec = get_formal_grammar_spec()
        base = contrato_gramatical()

        self.assertEqual(spec["notacion"], base["notacion"])
        self.assertEqual(spec["simbolo_inicial"], SIMBOLO_INICIAL)
        self.assertEqual(tuple(spec["variables"]), VARIABLES)
        self.assertEqual(tuple(spec["terminales"]), TERMINALES)
        self.assertEqual(set(spec["variables"]) & set(spec["terminales"]), set())
        self.assertIn(spec["simbolo_inicial"], spec["variables"])

        self.assertEqual(spec["total_producciones"], 8)
        self.assertEqual([p["id"] for p in spec["producciones"]], [f"P{i}" for i in range(1, 9)])
        self.assertEqual(
            [(p["lhs"], p["rhs"]) for p in spec["producciones"]],
            list(PRODUCCIONES),
        )
        for prod in spec["producciones"]:
            self.assertTrue(prod["parser_function"])
            self.assertGreater(len(prod["rhs_symbols"]), 0)

        self.assertIn("Tipo 2", spec["jerarquia_chomsky"]["tipo"])
        self.assertIn("Libre de Contexto", spec["jerarquia_chomsky"]["tipo"])
        self.assertIn("PDA", spec["jerarquia_chomsky"]["reconocedor"])

    def test_02_single_field_valid_log_exact_leftmost_derivation_and_parse_tree_alignment(self):
        log = '2026-09-20T14:32:05 192.168.1.10 ERROR LOGIN_FAILED {"user":"admin"}'
        res = analyze_single_log(log, line_number=1)

        self.assertTrue(res["is_valid"])
        _assert_valid_leftmost_derivation(self, res)
        deriv = res["leftmost_derivation"]
        self.assertEqual(deriv["status"], "DERIVACION_COMPLETA_VALIDA")
        self.assertEqual(deriv["productions_used"], ["P1", "P2", "P3", "P5", "P6"])
        self.assertEqual(
            deriv["final_terminal_str"],
            "TIMESTAMP IP SEVERITY EVENT_TYPE LBRACE STRING COLON STRING RBRACE",
        )
        self.assertIsNone(deriv["semantic_note"])

    def test_03_multiple_fields_valid_log_uses_p4_p3_p5_p6_p7_leftmost_order(self):
        log = '2026-09-20T14:32:05 192.168.1.10 ERROR LOGIN_FAILED {"user":"admin","attempts":3,"code":401}'
        res = analyze_single_log(log, line_number=1)

        self.assertTrue(res["is_valid"])
        _assert_valid_leftmost_derivation(self, res)
        deriv = res["leftmost_derivation"]
        self.assertEqual(
            deriv["productions_used"],
            ["P1", "P2", "P4", "P5", "P6", "P4", "P5", "P7", "P3", "P5", "P7"],
        )
        self.assertEqual(len(deriv["final_terminal_sequence"]), 17)

    def test_04_nested_objects_valid_log_exercises_p8_recursion_to_multiple_depths(self):
        # 1 nivel de anidamiento
        log_1 = '2024-02-29T23:59:59 10.0.0.5 CRITICAL PRIVILEGE_ESCALATION {"user":"root","ctx":{"port":22}}'
        res_1 = analyze_single_log(log_1, line_number=1)
        self.assertTrue(res_1["is_valid"])
        _assert_valid_leftmost_derivation(self, res_1)
        self.assertEqual(
            res_1["leftmost_derivation"]["productions_used"],
            ["P1", "P2", "P4", "P5", "P6", "P3", "P5", "P8", "P2", "P3", "P5", "P7"],
        )

        # 2 niveles de anidamiento con múltiples campos internos
        log_2 = (
            '2026-10-17T08:43:29 192.168.1.10 WARNING PORT_SCAN '
            '{"user":"root","ctx":{"net":{"port":22,"proto":"tcp"}}}'
        )
        res_2 = analyze_single_log(log_2, line_number=2)
        self.assertTrue(res_2["is_valid"])
        _assert_valid_leftmost_derivation(self, res_2)
        prods_2 = res_2["leftmost_derivation"]["productions_used"]
        self.assertEqual(prods_2.count("P8"), 2)
        self.assertEqual(prods_2.count("P2"), 3)

    def test_05_lexical_error_produces_no_derivation_and_marks_lexical_phase(self):
        lexical_cases = [
            '2026-09-20T14:32:05 192.168.1.10 @ ERROR LOGIN_FAILED {"user":"admin"}',
            '2026-13-17T08:43:29 192.168.1.10 ERROR LOGIN_FAILED {"user":"admin"}',
            '2026-09-20T14:32:05 192.168.1.10 ERROR LOGIN_FAILED {"attempts":007}',
        ]
        for log in lexical_cases:
            with self.subTest(log=log):
                res = analyze_single_log(log, line_number=1)
                self.assertFalse(res["valid_lexical"])
                self.assertFalse(res["valid_syntactic"])
                deriv = res["leftmost_derivation"]
                self.assertFalse(deriv["available"])
                self.assertEqual(deriv["status"], "NO_INICIADA_POR_ERROR_LEXICO")
                self.assertEqual(deriv["phase_failed"], "lexical")
                self.assertEqual(deriv["steps"], [])
                self.assertEqual(deriv["total_steps"], 0)
                self.assertFalse(deriv["terminal_yield_matches_tokens"])
                self.assertTrue(deriv["error_detail"])

    def test_06_syntactic_error_produces_no_fake_derivation_and_marks_syntactic_phase(self):
        syntactic_cases = [
            '2026-09-20T14:32:05 192.168.1.10 ERROR LOGIN_FAILED {"user":"admin","attempts":3',
            '2026-09-20T14:32:05 192.168.1.10 ERROR LOGIN_FAILED {}',
            '2026-09-20T14:32:05 192.168.1.10 ERROR LOGIN_FAILED {"user":"admin"} EXTRA',
            '2026-09-20T14:32:05 192.168.1.10 ERROR LOGIN_FAILED {"user" "admin"}',
            'ESTO_NO_ES_UN_LOG_VALIDO',
        ]
        for log in syntactic_cases:
            with self.subTest(log=log):
                res = analyze_single_log(log, line_number=1)
                self.assertTrue(res["valid_lexical"])
                self.assertFalse(res["valid_syntactic"])
                deriv = res["leftmost_derivation"]
                self.assertFalse(deriv["available"])
                self.assertEqual(deriv["status"], "DETENIDA_POR_ERROR_SINTACTICO")
                self.assertEqual(deriv["phase_failed"], "syntactic")
                self.assertEqual(deriv["steps"], [])
                self.assertEqual(deriv["total_steps"], 0)
                self.assertFalse(deriv["terminal_yield_matches_tokens"])
                self.assertIn("Error Sintáctico", deriv["error_detail"])

    def test_07_semantic_and_security_errors_preserve_valid_syntactic_derivation_with_clear_separation(self):
        post_cases = [
            '2027-02-29T12:35:42 192.168.50.12 ERROR LOGIN_FAILED {"user":"admin","attempts":3}',
            '2026-09-20T14:32:05 192.168.256.10 ERROR LOGIN_FAILED {"user":"admin"}',
            '2026-09-20T14:32:05 192.168.1.10 ERROR LOGIN_FAILED {"user":"a","user":"b"}',
            '2026-09-20T14:32:05 192.168.1.10 ERROR LOGIN_FAILED {"user":"admin\'); DROP TABLE logs;--"}',
        ]
        for log in post_cases:
            with self.subTest(log=log):
                res = analyze_single_log(log, line_number=1)
                self.assertTrue(res["valid_lexical"])
                self.assertTrue(res["valid_syntactic"])
                self.assertFalse(res["is_valid"])
                _assert_valid_leftmost_derivation(self, res)
                deriv = res["leftmost_derivation"]
                self.assertEqual(deriv["status"], "DERIVACION_SINTACTICA_VALIDA_CON_RECHAZO_POSTERIOR")
                self.assertIsNotNone(deriv["semantic_note"])
                self.assertIn("L(G)", deriv["semantic_note"])

    def test_08_http_tab4_renders_grammar_p1_to_p8_derivations_and_preserves_trees_and_other_tabs(self):
        batch = "\n".join([
            '2026-09-20T14:32:05 192.168.1.10 ERROR LOGIN_FAILED {"user":"admin","attempts":3}',
            '2024-02-29T23:59:59 10.0.0.5 CRITICAL PRIVILEGE_ESCALATION {"user":"root","ctx":{"port":22}}',
            '2027-02-29T12:35:42 192.168.50.12 ERROR LOGIN_FAILED {"user":"admin"}',
            '2026-09-20T14:32:05 192.168.1.10 @ ERROR LOGIN_FAILED {"user":"admin"}',
            '2026-09-20T14:32:05 192.168.1.10 ERROR LOGIN_FAILED {"user":"admin"',
        ])

        ctx = analyze_logs_input(batch, persist_reports=False, is_demo=False)
        self.assertIn("formal_grammar", ctx)
        self.assertEqual(len(ctx["results"]), 5)

        with self.app.test_client() as client:
            with client.get("/") as r_get:
                self.assertEqual(r_get.status_code, 200)
                html_get = r_get.get_data(as_text=True)
            self.assertIn('id="sec-gramatica-formal-g"', html_get)
            self.assertIn("G = (V, T, P, S)", html_get)

            with client.post("/", data={"log_input": batch}) as r_post:
                self.assertEqual(r_post.status_code, 200)
                html = r_post.get_data(as_text=True)

        # Extraer estrictamente el bloque de la Pestaña 4 (#tab-arboles-gen)
        tab4_start = html.index('id="tab-arboles-gen"')
        tab3_start = html.index('id="tab-catalogo-jflap"')
        self.assertGreater(tab4_start, tab3_start)
        tab4_html = html[tab4_start:]
        before_tab4_html = html[:tab4_start]

        # La sección de gramática formal reside únicamente en la Pestaña 4
        self.assertNotIn('id="sec-gramatica-formal-g"', before_tab4_html)
        self.assertIn('id="sec-gramatica-formal-g"', tab4_html)

        # Gramática formal, P1..P8 y funciones reales del parser presentes en Pestaña 4
        for expected_fragment in (
            "G = (V, T, P, S)",
            "Tipo 2 — Gramática Libre de Contexto",
            "P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8",
            "parse_payload()",
            "parse_fields()",
            "parse_field()",
            "parse_value()",
            "Derivación Formal por la Izquierda",
            "Coincidencia exacta 1:1 con los tokens del log",
            "Sin derivación — Fase léxica rechazada",
            "Derivación detenida — Error sintáctico",
            "rechazo posterior: ERROR SEMÁNTICO",
            # Árboles y PDA existentes preservados
            "Traza de Aceptación del Autómata de Pila (PDA)",
            "Árbol Sintáctico General",
            "Árbol Semántico General",
        ):
            self.assertIn(expected_fragment, tab4_html)

        # Pestaña 3 (JFLAP) intacta
        self.assertIn("SOC_JFF_COMPLETOS.zip", before_tab4_html)


if __name__ == "__main__":
    unittest.main()
