"""Read-only Perform candidates projected from already decoded host records.

The three field sets were observed in the supplied Factory/Mixed audit exports.
The with-curve shape also occurs in 26 original user-supplied Perform mappings.
Matching that shape does not establish runtime behavior or resolve source names.
This module does not parse binary data, promote unverified mappings, or establish
runtime behavior. Slot/label association is an explicit inference from the saved
perfControllerName; controlID is never a slot number. Raw cached state is untouched.
"""
from collections import defaultdict
import math
import re


BASE_FIELDS = {'moduleUUID', 'controlName', 'controller_min', 'controller_max',
               'controlType', 'perfControllerName'}
LAYOUTS = {frozenset(BASE_FIELDS): 'name-only',
           frozenset(BASE_FIELDS | {'controlID'}): 'with-control-id',
           frozenset(BASE_FIELDS | {'curve'}): 'with-curve'}
LAYOUT_EVIDENCE = {'name-only': 'audit-only-shape',
                   'with-control-id': 'audit-only-shape',
                   'with-curve': 'native-fixture-shape'}
KINDS = {'moduleUUID': ('utf8', 5), 'controlName': ('utf8', 5),
         'perfControllerName': ('utf8', 5), 'controller_min': ('float64', 4),
         'controller_max': ('float64', 4), 'controlType': ('int32', 1),
         'controlID': ('int32', 1), 'curve': ('float64', 4)}
CSV_FIELDS = ('record', 'offset', 'controller_name_raw', 'layout', 'layout_evidence',
              'source_kind_inferred', 'source_index_inferred', 'source_status',
              'source_label', 'source_saved_value', 'module_uuid', 'control_id',
              'target_status', 'min_raw', 'max_raw', 'reversed_range', 'curve_raw',
              'legacy_control_id_raw', 'interpretation')
INTERPRETATION = 'saved reference; Perform role/slot inference; runtime unverified'


def _fields(mapping):
    """Accept only the typed, flat, observed layouts; unknown extensions stay raw."""
    if not isinstance(mapping, dict):
        return None
    if (not isinstance(mapping.get('record'), str)
            or not re.fullmatch(r'c_[0-9]+', mapping['record'])
            or mapping.get('uninterpreted_children') != []):
        return None
    raw = mapping.get('raw_fields')
    if not isinstance(raw, list) or not 6 <= len(raw) <= 7:
        return None
    fields = {}
    for prop in raw:
        if not isinstance(prop, dict):
            return None
        name = prop.get('name')
        if not isinstance(name, str) or name not in KINDS or name in fields:
            return None
        kind, tag = KINDS[name]
        if (prop.get('type') != kind or type(prop.get('type_tag')) is not int
                or prop['type_tag'] != tag or prop.get('decoded') is not True):
            return None
        value = prop.get('value')
        if kind == 'utf8' and (not isinstance(value, str) or not value):
            return None
        if kind == 'int32' and (type(value) is not int or not -(2**31) <= value < 2**31):
            return None
        if kind == 'float64' and (type(value) is not float or not math.isfinite(value)):
            return None
        fields[name] = value
    layout = LAYOUTS.get(frozenset(fields))
    if (layout is None or fields['controlType'] != 3
            or not re.fullmatch(r'[0-9a-fA-F]{32}', fields['moduleUUID'])):
        return None
    # A corrupt/inconsistent cached projection must not acquire a new source link.
    if (mapping.get('kind') != 'unverified-mapping'
            or mapping.get('module_uuid') != fields['moduleUUID'].lower()
            or mapping.get('control_id') != fields['controlName']
            or type(mapping.get('control_type_raw')) is not int or mapping['control_type_raw'] != 3
            or type(mapping.get('min_raw')) is not float or type(mapping.get('max_raw')) is not float
            or mapping.get('min_raw') != fields['controller_min']
            or mapping.get('max_raw') != fields['controller_max']
            or ('curve' in fields and type(mapping.get('curve_raw')) is not float)
            or mapping.get('curve_raw') != fields.get('curve')):
        return None
    return fields, layout


def project_perform_candidates(state):
    """Return small references into mappings/perform; never mutate either list."""
    sources = defaultdict(list)
    for index, control in enumerate(state['perform']):
        kind, number = control.get('kind'), control.get('index')
        if kind in ('knob', 'button') and type(number) is int:
            sources[(kind, number)].append(index)
    candidates = []
    for index, mapping in enumerate(state['mappings']):
        observed = _fields(mapping)
        if observed is None:
            continue
        fields, layout = observed
        name = fields['perfControllerName']
        match = re.fullmatch(r'(Knob [1-9]|Button [1-4])', name)
        kind = name.split(' ')[0].lower() if match else None
        number = int(name.split(' ')[1]) if match else None
        matches = sources.get((kind, number), []) if match else []
        entry = matches[0] if len(matches) == 1 else None
        source_status = ('unrecognized-controller-name' if not match else
                         'ambiguous-saved-perform-control' if len(matches) > 1 else
                         'no-saved-perform-control' if not matches else
                         'matched-saved-perform-control')
        candidates.append({'mapping_index': index, 'controller_name_raw': name,
            'layout': layout, 'layout_evidence': LAYOUT_EVIDENCE[layout],
            'source_kind_inferred': kind, 'source_index_inferred': number,
            'perform_entry_index': entry, 'source_status': source_status,
            'legacy_control_id_raw': fields.get('controlID')})
    return candidates


def with_perform_candidates(state):
    """Add an export-only projection, recomputed even if an input has a stale view."""
    return {**state, 'perform_mapping_candidates': project_perform_candidates(state)}


def candidate_rows(state):
    """Flatten candidate references for the compact CSV; raw evidence stays in JSON."""
    for candidate in state['perform_mapping_candidates']:
        mapping = state['mappings'][candidate['mapping_index']]
        index = candidate['perform_entry_index']
        source = state['perform'][index] if index is not None else {}
        yield {**{key: mapping.get(key) for key in
                  ('record', 'offset', 'module_uuid', 'control_id', 'target_status',
                   'min_raw', 'max_raw', 'reversed_range', 'curve_raw')},
               **{key: value for key, value in candidate.items() if key in CSV_FIELDS},
               'source_label': source.get('label'), 'source_saved_value': source.get('saved_value'),
               'interpretation': INTERPRETATION}
