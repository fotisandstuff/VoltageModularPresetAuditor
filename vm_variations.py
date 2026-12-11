"""Parent-scoped native Variation inventory; no recall or private-state execution.

Three untouched user presets witness snapshots/snapshot_N/snapshot/mod_N.
The saved active integer is retained. Matching it to a record suffix is explicitly
an inference, not a UI-numbering rule or proof of the current runtime state.
"""
from collections import Counter
import hashlib
import math
import re
import struct

from vm_native import Blob

UUID = re.compile(r'[0-9a-fA-F]{32}')
HASH = re.compile(r'[0-9a-f]{64}')
ACTIVE_EVIDENCE = 'record-suffix candidate; UI numbering and runtime selection unverified'
SNAPSHOT_CSV_FIELDS = ('record', 'index_raw', 'name', 'id_raw', 'active_snapshot_raw',
    'active_record_candidate', 'module_records', 'unresolved_module_records',
    'saved_fields', 'opaque_fields', 'offset', 'end', 'sha256')
FIELD_CSV_FIELDS = ('snapshot_record', 'snapshot_index_raw', 'snapshot_name',
    'module_record', 'module_uuid', 'target_status', 'name', 'type_tag', 'type',
    'value', 'decoded', 'raw_hex', 'offset', 'end', 'encoded_sha256')


def _signature(node, raw):
    return {'offset': node.start, 'end': node.end,
            'sha256': hashlib.sha256(memoryview(raw)[node.start:node.end]).hexdigest()}


def _exact(node, fields):
    return ({p.name for p in node.properties} == set(fields)
            and all(p.decoded and p.tag == fields[p.name] for p in node.properties))


def _target(uid, current, saved):
    if saved[uid] != 1:
        return 'ambiguous-snapshot-module-id'
    if current[uid] > 1:
        return 'ambiguous-current-module-id'
    return 'resolved-current-module' if current[uid] == 1 else 'unresolved-current-module-id'


def read_variations(asset, state):
    """Return True only for the witnessed structural subset; keep other shapes opaque."""
    if asset.kind != 'preset':
        return False
    section = asset.root.child('snapshots')
    if section is None:
        return False
    current = Counter(m['module_uuid'] for m in state['modules'])
    try:
        if not _exact(section, {'num-snaps': 1, 'active-snapshot': 1}):
            raise ValueError('section fields/types')
        count = section.value('num-snaps')
        if count != len(section.children) or count < 0:
            raise ValueError('snapshot count')
        variations = []
        ids = set()
        for index, entry in enumerate(section.children):
            if (entry.name != f'snapshot_{index}' or not _exact(entry, {'name': 5, 'id': 1})
                    or len(entry.children) != 1 or entry.value('id') < 0
                    or entry.value('id') in ids):
                raise ValueError('snapshot record/name/id')
            ids.add(entry.value('id'))
            body = entry.children[0]
            if (body.name != 'snapshot' or not _exact(body, {'numModule': 1})
                    or body.value('numModule') != len(body.children) or body.value('numModule') < 0):
                raise ValueError('snapshot module count/container')
            for position, module in enumerate(body.children):
                uid = module.prop('module-id')
                if (module.name != f'mod_{position}' or module.children or uid is None
                        or uid.tag != 5 or not uid.decoded or not isinstance(uid.value, str)
                        or not UUID.fullmatch(uid.value)):
                    raise ValueError('snapshot module identity/structure')
            saved = Counter(m.value('module-id').lower() for m in body.children)
            variations.append({'record': entry.name, 'index_raw': index,
                'name': entry.value('name'), 'id_raw': entry.value('id'),
                **_signature(entry, asset.raw), 'raw_fields': [p.record() for p in entry.properties],
                'snapshot_offset': body.start, 'module_count_field': body.prop('numModule').record(),
                'modules': [{'record': m.name, 'module_uuid': m.value('module-id').lower(),
                    'target_status': _target(m.value('module-id').lower(), current, saved),
                    **_signature(m, asset.raw), 'fields': [p.record() for p in m.properties]}
                    for m in body.children]})
    except ValueError as exc:
        state['coverage']['variation_snapshots'] = 'unverified-layout'
        state['issues'].append(f'Snapshots retained as an unverified host section: {exc}')
        return False
    active = section.value('active-snapshot')
    state['variation_section'] = {**_signature(section, asset.raw),
        'raw_fields': [p.record() for p in section.properties],
        'active_snapshot_raw': active,
        'active_record_candidate': f'snapshot_{active}' if 0 <= active < count else None,
        'active_interpretation': ACTIVE_EVIDENCE}
    state['variation_count'] = count
    state['variations'] = variations
    state['coverage']['variation_snapshots'] = 'observed-native-layout'
    unresolved = sum(m['target_status'] != 'resolved-current-module'
                     for v in variations for m in v['modules'])
    if unresolved:
        state['issues'].append(f'{unresolved} snapshot module references unresolved/ambiguous; no dependencies inferred')
    return True


def snapshot_rows(state):
    section = state.get('variation_section', {})
    for variation in state.get('variations', []):
        fields = [p for m in variation['modules'] for p in m['fields'] if p['name'] != 'module-id']
        yield {**{k: variation[k] for k in ('record', 'index_raw', 'name', 'id_raw', 'offset', 'end', 'sha256')},
            'active_snapshot_raw': section['active_snapshot_raw'],
            'active_record_candidate': section['active_record_candidate'],
            'module_records': len(variation['modules']),
            'unresolved_module_records': sum(m['target_status'] != 'resolved-current-module'
                for m in variation['modules']),
            'saved_fields': len(fields), 'opaque_fields': sum(isinstance(p['value'], dict) for p in fields)}


def field_rows(state):
    for v in state.get('variations', []):
        for m in v['modules']:
            for p in m['fields']:
                yield {'snapshot_record': v['record'], 'snapshot_index_raw': v['index_raw'],
                    'snapshot_name': v['name'], 'module_record': m['record'],
                    'module_uuid': m['module_uuid'], 'target_status': m['target_status'], **p}


def compact_variations(state):
    """Bound the HTML view; the compressed JSON and CSV exports remain complete."""
    if 'variation_section' not in state:
        return {}
    section = state['variation_section']
    snapshots = []
    for index, row in enumerate(snapshot_rows(state)):
        if index == 100:
            break
        snapshots.append({k: (v[:160] if isinstance(v, str) else v) for k, v in row.items()
                          if k not in ('offset', 'end', 'sha256')})
    fields = []
    for row in field_rows(state):
        if row['name'] == 'module-id':
            continue
        if len(fields) == 1000:
            break
        value = row['value']
        evidence = 'typed value' if row['decoded'] else 'undecoded value'
        if isinstance(value, dict):
            value = f"{value['bytes']} bytes; SHA-256 {value['sha256']}"
            evidence = 'opaque payload'
        fields.append([row[k] for k in ('snapshot_record', 'module_uuid', 'target_status', 'name', 'type')]
                      + [str(value)[:160], evidence])
    return {'variation_preview': {'active_snapshot_raw': section['active_snapshot_raw'],
        'active_record_candidate': section['active_record_candidate'],
        'snapshots': snapshots, 'fields': fields}}


def _hash(value):
    return isinstance(value, str) and HASH.fullmatch(value) is not None


def _signature_valid(item, start, end):
    return (type(item.get('offset')) is int and type(item.get('end')) is int
            and start <= item['offset'] < item['end'] <= end and _hash(item.get('sha256')))


def _property_valid(p, start, end):
    keys = {'name', 'type_tag', 'type', 'value', 'offset', 'end', 'encoded_sha256', 'decoded', 'raw_hex'}
    if (not isinstance(p, dict) or set(p) != keys or not isinstance(p['name'], str) or not p['name']
            or type(p['offset']) is not int or type(p['end']) is not int
            or not start <= p['offset'] < p['end'] <= end or not _hash(p['encoded_sha256'])
            or type(p['type_tag']) is not int or not 0 <= p['type_tag'] <= 255
            or type(p['decoded']) is not bool or not isinstance(p['raw_hex'], str)):
        return False
    tag, value = p['type_tag'], p['value']
    kind = {0: 'void', 1: 'int32', 2: 'bool', 3: 'bool', 4: 'float64', 5: 'utf8',
            6: 'int64', 8: 'binary', 9: 'undefined'}.get(tag, f'unknown-tag-{tag}')
    if p['type'] != kind:
        return False
    if isinstance(value, dict):
        return (set(value) == {'payload_offset', 'bytes', 'sha256'}
            and type(value['payload_offset']) is int and type(value['bytes']) is int and value['bytes'] >= 0
            and p['offset'] < value['payload_offset'] <= p['end']
            and value['payload_offset'] + value['bytes'] == p['end'] and _hash(value['sha256'])
            and tag not in (0, 1, 2, 3, 4, 6, 9) and p['decoded'] == (tag == 8) and p['raw_hex'] == '')
    try:
        if tag in (0, 9) and value is None and p['decoded']:
            encoded = b'' if tag == 0 else b'\x09'
        elif tag in (1, 6) and type(value) is int and p['decoded']:
            encoded = bytes([tag]) + value.to_bytes(4 if tag == 1 else 8, 'little', signed=True)
        elif tag in (2, 3) and type(value) is bool and value == (tag == 2) and p['decoded']:
            encoded = bytes([tag])
        elif tag == 4 and re.fullmatch(r'[0-9a-f]{16}', p['raw_hex']):
            raw = bytes.fromhex(p['raw_hex'])
            numeric = struct.unpack('<d', raw)[0]
            if math.isfinite(numeric):
                if type(value) is not float or not p['decoded'] or struct.pack('<d', value) != raw:
                    return False
            elif value is not None or p['decoded']:
                return False
            encoded = b'\x04' + raw
        elif tag == 5 and isinstance(value, str) and p['decoded']:
            encoded = b'\x05' + value.encode('utf-8') + b'\0'
        else:
            return False
        return ((tag == 4 or p['raw_hex'] == '')
                and hashlib.sha256(encoded).hexdigest() == p['encoded_sha256'])
    except (ValueError, OverflowError, UnicodeError):
        return False


def _properties_valid(fields, start, end):
    if not isinstance(fields, list):
        return False
    names = set()
    for p in fields:
        if not _property_valid(p, start, end) or p['name'] in names:
            return False
        names.add(p['name'])
        start = p['end']
    return True


def _typed_fields(fields, specification):
    return ({p['name'] for p in fields} == set(specification)
            and all(p['type_tag'] == specification[p['name']] and p['decoded'] for p in fields))


def valid_cached_variations(state):
    """Validate derived claims and typed evidence before accepting cached snapshots."""
    variations = state.get('variations')
    if 'variation_section' not in state:
        return state.get('variation_count') is None and variations == [] and state['coverage'].get(
            'variation_snapshots') != 'observed-native-layout'
    section = state['variation_section']
    count = state.get('variation_count')
    if (not isinstance(section, dict) or set(section) != {'offset', 'end', 'sha256', 'raw_fields',
            'active_snapshot_raw', 'active_record_candidate', 'active_interpretation'}
            or type(count) is not int or count < 0 or not isinstance(variations, list) or len(variations) != count
            or state['coverage'].get('variation_snapshots') != 'observed-native-layout'
            or type(state.get('file_bytes')) is not int or not _signature_valid(section, 0, state['file_bytes'])
            or not _properties_valid(section['raw_fields'], section['offset'], section['end'])
            or not _typed_fields(section['raw_fields'], {'num-snaps': 1, 'active-snapshot': 1})):
        return False
    raw = {p['name']: p['value'] for p in section['raw_fields']}
    active = section['active_snapshot_raw']
    if (type(active) is not int or raw != {'num-snaps': count, 'active-snapshot': active}
            or section['active_record_candidate'] != (f'snapshot_{active}' if 0 <= active < count else None)
            or section['active_interpretation'] != ACTIVE_EVIDENCE):
        return False
    current = Counter(m['module_uuid'] for m in state['modules'])
    ids = set()
    start = section['raw_fields'][-1]['end']
    for index, v in enumerate(variations):
        if (not isinstance(v, dict) or set(v) != {'record', 'index_raw', 'name', 'id_raw', 'offset', 'end',
                'sha256', 'raw_fields', 'snapshot_offset', 'module_count_field', 'modules'}
                or v['record'] != f'snapshot_{index}' or type(v['index_raw']) is not int or v['index_raw'] != index
                or not _signature_valid(v, start, section['end'])
                or not _properties_valid(v['raw_fields'], v['offset'], v['end'])
                or not _typed_fields(v['raw_fields'], {'name': 5, 'id': 1})
                or type(v['id_raw']) is not int or v['id_raw'] < 0 or v['id_raw'] in ids
                or {p['name']: p['value'] for p in v['raw_fields']} != {'name': v['name'], 'id': v['id_raw']}
                or type(v['snapshot_offset']) is not int or not v['raw_fields'][-1]['end'] < v['snapshot_offset'] < v['end']
                or not _property_valid(v['module_count_field'], v['snapshot_offset'], v['end'])
                or not _typed_fields([v['module_count_field']], {'numModule': 1})
                or not isinstance(v['modules'], list) or v['module_count_field']['value'] != len(v['modules'])):
            return False
        ids.add(v['id_raw'])
        if not all(isinstance(m, dict) and isinstance(m.get('module_uuid'), str)
                   and UUID.fullmatch(m['module_uuid']) for m in v['modules']):
            return False
        saved = Counter(m['module_uuid'] for m in v['modules'])
        position_start = v['module_count_field']['end']
        for position, m in enumerate(v['modules']):
            if (set(m) != {'record', 'module_uuid', 'target_status', 'offset', 'end', 'sha256', 'fields'}
                    or m['record'] != f'mod_{position}' or not _signature_valid(m, position_start, v['end'])
                    or not _properties_valid(m['fields'], m['offset'], m['end'])):
                return False
            uid = next((p for p in m['fields'] if p['name'] == 'module-id'), None)
            if (uid is None or uid['type_tag'] != 5 or not uid['decoded']
                    or not isinstance(uid['value'], str) or uid['value'].lower() != m['module_uuid']
                    or m['target_status'] != _target(m['module_uuid'], current, saved)):
                return False
            position_start = m['end']
        start = v['end']
    return True
