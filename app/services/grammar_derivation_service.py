"""
Servicio de Gramática Formal G = (V, T, P, S) y Derivaciones por la Izquierda (Fase 2).

Fuente única de verdad de la gramática:
  - Reutiliza `laboratorio_sintactico/gramatica.py` (`SIMBOLO_INICIAL`, `VARIABLES`,
    `TERMINALES`, `PRODUCCIONES`, `contrato_gramatical`).
  - NO implementa un segundo parser ni inventa derivaciones: construye la derivación
    por la izquierda recorriendo en preorden izquierdo el árbol sintáctico real
    (`general_syn_dict`) producido por `analyzer_service.analyze_single_log`.
  - Verifica formalmente que cada sustitución reemplace el no terminal más a la
    izquierda y que la secuencia final de terminales coincida 1:1 con los tokens
    reales del registro analizado.
"""

from laboratorio_sintactico.gramatica import (
    PRODUCCIONES,
    SIMBOLO_INICIAL,
    TERMINALES,
    VARIABLES,
    contrato_gramatical,
)

VARIABLES_SET = frozenset(VARIABLES)
TERMINALES_SET = frozenset(TERMINALES)

# Correspondencia verificada entre cada producción P1..P8 de `laboratorio_sintactico/gramatica.py`
# y las funciones reales del parser descendente recursivo en `app/services/analyzer_service.py`.
PRODUCTION_PARSER_METADATA = {
    ('S', 'TIMESTAMP IP SEVERITY EVENT_TYPE PAYLOAD'): {
        'id': 'P1',
        'parser_function': 'analyze_single_log() [match × 4 + parse_payload()]',
        'parser_file': 'app/services/analyzer_service.py',
        'role': 'Estructura raíz del registro SOC: cabecera fija de 4 tokens + objeto PAYLOAD.',
    },
    ('PAYLOAD', 'LBRACE FIELDS RBRACE'): {
        'id': 'P2',
        'parser_function': 'parse_payload()',
        'parser_file': 'app/services/analyzer_service.py',
        'role': 'Objeto JSON delimitado por llaves balanceadas ({ PUSH / } POP en PDA) con al menos un campo.',
    },
    ('FIELDS', 'FIELD'): {
        'id': 'P3',
        'parser_function': 'parse_fields() [caso base sin COMMA]',
        'parser_file': 'app/services/analyzer_service.py',
        'role': 'Lista de atributos JSON con un único par clave-valor (o último campo de la lista).',
    },
    ('FIELDS', 'FIELD COMMA FIELDS'): {
        'id': 'P4',
        'parser_function': 'parse_fields() [rama recursiva tras match("COMMA")]',
        'parser_file': 'app/services/analyzer_service.py',
        'role': 'Lista recursiva a la derecha de múltiples pares clave-valor separados por coma.',
    },
    ('FIELD', 'STRING COLON VALUE'): {
        'id': 'P5',
        'parser_function': 'parse_field()',
        'parser_file': 'app/services/analyzer_service.py',
        'role': 'Miembro JSON compuesto por clave STRING, separador COLON (:) y valor VALUE.',
    },
    ('VALUE', 'STRING'): {
        'id': 'P6',
        'parser_function': 'parse_value() [rama cur == "STRING"]',
        'parser_file': 'app/services/analyzer_service.py',
        'role': 'Valor escalar de tipo cadena JSON entre comillas dobles.',
    },
    ('VALUE', 'NUMBER'): {
        'id': 'P7',
        'parser_function': 'parse_value() [rama cur == "NUMBER"]',
        'parser_file': 'app/services/analyzer_service.py',
        'role': 'Valor escalar entero no negativo sin ceros iniciales.',
    },
    ('VALUE', 'PAYLOAD'): {
        'id': 'P8',
        'parser_function': 'parse_value() [rama cur == "LBRACE" → parse_payload()]',
        'parser_file': 'app/services/analyzer_service.py',
        'role': 'Valor compuesto recursivo (objeto JSON anidado), origen de la no regularidad (Tipo 2 / PDA).',
    },
}


def _build_production_lookup():
    lookup = {}
    ordered = []
    for idx, (lhs, rhs_str) in enumerate(PRODUCCIONES, start=1):
        meta = PRODUCTION_PARSER_METADATA.get((lhs, rhs_str))
        if meta is None:
            raise ValueError(f"Producción sin mapeo de parser registrado: {lhs} -> {rhs_str}")
        rhs_tuple = tuple(rhs_str.split())
        entry = {
            'index': idx,
            'id': meta['id'],
            'lhs': lhs,
            'rhs': rhs_str,
            'rhs_symbols': rhs_tuple,
            'rule_text': f"{lhs} → {rhs_str}",
            'parser_function': meta['parser_function'],
            'parser_file': meta['parser_file'],
            'role': meta['role'],
        }
        lookup[(lhs, rhs_tuple)] = entry
        ordered.append(entry)
    return lookup, tuple(ordered)


PRODUCTION_LOOKUP, ORDERED_PRODUCTIONS = _build_production_lookup()


def get_formal_grammar_spec():
    """
    Devuelve la especificación formal completa de G = (V, T, P, S) reutilizando
    `laboratorio_sintactico.gramatica.contrato_gramatical()` como fuente de verdad.
    """
    base = contrato_gramatical()
    return {
        'notacion': base['notacion'],
        'simbolo_inicial': base['simbolo_inicial'],
        'variables': list(base['variables']),
        'terminales': list(base['terminales']),
        'variables_set_notation': 'V = { ' + ', '.join(base['variables']) + ' }',
        'terminales_set_notation': 'T = { ' + ', '.join(base['terminales']) + ' }',
        'total_variables': len(base['variables']),
        'total_terminales': len(base['terminales']),
        'total_producciones': len(ORDERED_PRODUCTIONS),
        'producciones': [dict(p) for p in ORDERED_PRODUCTIONS],
        'jerarquia_chomsky': {
            'tipo': 'Tipo 2 — Gramática Libre de Contexto (GLC / CFG)',
            'forma_reglas': 'A → α, con A ∈ V y α ∈ (V ∪ T)+ (sin producciones ε)',
            'reconocedor': 'Autómata de Pila (PDA) / Parser Descendente Recursivo LL(1)',
            'justificacion_no_regular': (
                'No pertenece al Tipo 3 (regular) porque las producciones P2 (PAYLOAD → LBRACE FIELDS RBRACE) '
                'y P8 (VALUE → PAYLOAD) generan anidamiento balanceado arbitrario de llaves { ... }, '
                'lo cual requiere memoria de pila (Lema de Bombeo para lenguajes regulares).'
            ),
        },
        'fuente_verdad': 'laboratorio_sintactico/gramatica.py ↔ app/services/analyzer_service.py',
        'limitaciones': base['limitaciones'],
    }


def _normalize_node_symbol(label):
    """Mapea la etiqueta visual del nodo raíz del árbol sintáctico ('LOG (Raíz S)') a 'S'."""
    if label == 'LOG (Raíz S)':
        return SIMBOLO_INICIAL
    return label


def build_unavailable_derivation(phase_failed, reason, status_label=None):
    """
    Construye un resultado explícito cuando no existe una derivación válida en G = (V, T, P, S),
    diferenciando error léxico vs error sintáctico sin generar derivaciones falsas.
    """
    if phase_failed == 'lexical':
        return {
            'available': False,
            'status': 'NO_INICIADA_POR_ERROR_LEXICO',
            'badge_text': 'Sin derivación — Fase léxica rechazada',
            'phase_failed': 'lexical',
            'syntactically_valid': False,
            'semantically_valid': False,
            'reason': (
                'El análisis sintáctico no se ejecutó porque la fase léxica rechazó al menos un lexema '
                '(transición al estado trampa qT en AFD / conjunto vacío ∅ en AFND).'
            ),
            'error_detail': reason,
            'initial_form': SIMBOLO_INICIAL,
            'steps': [],
            'total_steps': 0,
            'productions_used': [],
            'final_terminal_sequence': [],
            'final_terminal_str': '',
            'expected_token_types': [],
            'lexeme_pairs': [],
            'final_lexeme_str': '',
            'terminal_yield_matches_tokens': False,
            'semantic_note': None,
        }

    return {
        'available': False,
        'status': 'DETENIDA_POR_ERROR_SINTACTICO',
        'badge_text': 'Derivación detenida — Error sintáctico (w ∉ L(G))',
        'phase_failed': 'syntactic',
        'syntactically_valid': False,
        'semantically_valid': False,
        'reason': (
            'La secuencia de tokens no pertenece al lenguaje generado por G = (V, T, P, S); '
            'el parser real detuvo el reconocimiento y no se genera una derivación completa falsa.'
        ),
        'error_detail': reason,
        'initial_form': SIMBOLO_INICIAL,
        'steps': [],
        'total_steps': 0,
        'productions_used': [],
        'final_terminal_sequence': [],
        'final_terminal_str': '',
        'expected_token_types': [],
        'lexeme_pairs': [],
        'final_lexeme_str': '',
        'terminal_yield_matches_tokens': False,
        'semantic_note': None,
    }


def build_leftmost_derivation_from_parse_tree(
    syn_tree,
    tokens,
    semantic_valid=True,
    security_valid=True,
    log_status='VÁLIDO (ACEPTADO)',
):
    """
    Construye la derivación formal por la izquierda (S ⇒*_izq w) recorriendo en preorden
    izquierdo el árbol sintáctico real `syn_tree` generado por `analyze_single_log`.

    Verifica estrictamente:
      1. Cada paso aplica una producción real P1..P8 de `laboratorio_sintactico/gramatica.py`.
      2. En cada paso se sustituye exclusivamente el no terminal más a la izquierda.
      3. Al concluir, no quedan no terminales y la frontera de terminales coincide
         exactamente con `[t['type'] for t in tokens]`.
    """
    if not isinstance(syn_tree, dict) or not syn_tree.get('children'):
        raise ValueError("El árbol sintáctico real está vacío o mal formado.")

    # Extraer la secuencia exacta de producciones en preorden izquierdo del árbol sintáctico real
    applied_productions = []

    def _walk_leftmost(node):
        sym = _normalize_node_symbol(node.get('label', ''))
        children = node.get('children') or []
        if not children:
            if sym not in TERMINALES_SET:
                raise ValueError(f"Hoja inesperada en árbol sintáctico real: {sym!r}")
            return
        if sym not in VARIABLES_SET:
            raise ValueError(f"Nodo interior fuera de V en árbol sintáctico real: {sym!r}")

        rhs_syms = tuple(_normalize_node_symbol(ch.get('label', '')) for ch in children)
        prod = PRODUCTION_LOOKUP.get((sym, rhs_syms))
        if prod is None:
            raise ValueError(
                f"Producción no perteneciente a P de G=(V,T,P,S): {sym} -> {' '.join(rhs_syms)}"
            )
        applied_productions.append(prod)
        for ch in children:
            _walk_leftmost(ch)

    _walk_leftmost(syn_tree)

    # Ejecutar y verificar cada paso de derivación por la izquierda sobre la forma sentencial
    sentential = [SIMBOLO_INICIAL]
    steps = []

    for step_idx, prod in enumerate(applied_productions, start=1):
        nt_idx = next((i for i, sym in enumerate(sentential) if sym in VARIABLES_SET), None)
        if nt_idx is None:
            raise ValueError(f"No queda no terminal que expandir en el paso {step_idx}.")
        leftmost_nt = sentential[nt_idx]
        if leftmost_nt != prod['lhs']:
            raise ValueError(
                f"Inconsistencia en derivación izquierda (paso {step_idx}): "
                f"no terminal más a la izquierda es {leftmost_nt!r}, pero producción requiere {prod['lhs']!r}."
            )

        before_str = ' '.join(sentential)
        prefix_tokens = sentential[:nt_idx]
        suffix_tokens = sentential[nt_idx + 1:]
        new_sentential = prefix_tokens + list(prod['rhs_symbols']) + suffix_tokens
        after_str = ' '.join(new_sentential)

        steps.append({
            'step': step_idx,
            'production_id': prod['id'],
            'lhs': prod['lhs'],
            'rhs': prod['rhs'],
            'rule_text': prod['rule_text'],
            'parser_function': prod['parser_function'],
            'replaced_index': nt_idx,
            'prefix': ' '.join(prefix_tokens),
            'replaced_symbol': leftmost_nt,
            'inserted_symbols': prod['rhs'],
            'suffix': ' '.join(suffix_tokens),
            'sentential_before': before_str,
            'sentential_after': after_str,
        })
        sentential = new_sentential

    remaining_nt = [s for s in sentential if s in VARIABLES_SET]
    if remaining_nt:
        raise ValueError(f"Derivación incompleta: permanecen no terminales {remaining_nt}.")

    expected_token_types = [t['type'] for t in (tokens or [])]
    yield_matches = (sentential == expected_token_types)
    if not yield_matches:
        raise ValueError(
            f"La frontera terminal derivada ({sentential}) no coincide con los tokens reales ({expected_token_types})."
        )

    lexeme_pairs = [
        {
            'index': t.get('index', i),
            'terminal': t['type'],
            'lexeme': t['value'],
        }
        for i, t in enumerate(tokens or [], start=1)
    ]

    post_valid = bool(semantic_valid and security_valid)
    if post_valid:
        status = 'DERIVACION_COMPLETA_VALIDA'
        badge_text = 'Derivación izquierda completa — Válida en G = (V, T, P, S)'
        semantic_note = None
    else:
        status = 'DERIVACION_SINTACTICA_VALIDA_CON_RECHAZO_POSTERIOR'
        badge_text = f'Derivación sintáctica válida en G (rechazo posterior: {log_status})'
        semantic_note = (
            f'La cadena pertenece sintácticamente al lenguaje libre de contexto L(G) y posee derivación '
            f'izquierda completa, pero el registro fue rechazado posteriormente por {log_status}. '
            f'La validez sintáctica en G = (V, T, P, S) es independiente de la validación semántica y de seguridad.'
        )

    return {
        'available': True,
        'status': status,
        'badge_text': badge_text,
        'phase_failed': None,
        'syntactically_valid': True,
        'semantically_valid': bool(semantic_valid),
        'security_valid': bool(security_valid),
        'reason': None,
        'error_detail': None,
        'initial_form': SIMBOLO_INICIAL,
        'steps': steps,
        'total_steps': len(steps),
        'productions_used': [s['production_id'] for s in steps],
        'final_terminal_sequence': list(sentential),
        'final_terminal_str': ' '.join(sentential),
        'expected_token_types': expected_token_types,
        'lexeme_pairs': lexeme_pairs,
        'final_lexeme_str': ' '.join(p['lexeme'] for p in lexeme_pairs),
        'terminal_yield_matches_tokens': yield_matches,
        'semantic_note': semantic_note,
    }
