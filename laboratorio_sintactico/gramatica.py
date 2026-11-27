"""Contrato visible que refleja las producciones del parser original.

Fuente contrastada: analyzer_service.analyze_single_log: match, parse_payload,
parse_fields, parse_field, parse_value. No es un segundo parser.
"""

SIMBOLO_INICIAL = 'S'
VARIABLES = ('S', 'PAYLOAD', 'FIELDS', 'FIELD', 'VALUE')
TERMINALES = (
    'TIMESTAMP', 'IP', 'SEVERITY', 'EVENT_TYPE',
    'LBRACE', 'RBRACE', 'COMMA', 'COLON', 'STRING', 'NUMBER',
)
PRODUCCIONES = (
    ('S', 'TIMESTAMP IP SEVERITY EVENT_TYPE PAYLOAD'),
    ('PAYLOAD', 'LBRACE FIELDS RBRACE'),
    ('FIELDS', 'FIELD'),
    ('FIELDS', 'FIELD COMMA FIELDS'),
    ('FIELD', 'STRING COLON VALUE'),
    ('VALUE', 'STRING'),
    ('VALUE', 'NUMBER'),
    ('VALUE', 'PAYLOAD'),
)


def contrato_gramatical():
    return {
        'notacion': 'G = (V, T, P, S)',
        'variables': list(VARIABLES),
        'terminales': list(TERMINALES),
        'simbolo_inicial': SIMBOLO_INICIAL,
        'producciones': [{'izquierda': a, 'derecha': b} for a, b in PRODUCCIONES],
        'limitaciones': (
            'Lenguaje específico de registros SOC; no interpreta expresiones aritméticas ni relacionales. '
            'PAYLOAD y objetos anidados requieren al menos un campo. '
            'VALUE admite STRING, NUMBER entero sin signo y otro PAYLOAD.'
        ),
    }
