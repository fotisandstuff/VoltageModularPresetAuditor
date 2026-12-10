"""Bounded MIDI CC messages in the native seven-field host mapping layout.

Three controlled user presets witness this layout and CC/channel byte changes.
Message channels/values are serialized evidence, not runtime filtering or modes.
"""
from __future__ import annotations

import hashlib
import math
import re

FIELDS = {
    'moduleUUID': ('utf8', 5), 'controlName': ('utf8', 5),
    'controller_min': ('float64', 4), 'controller_max': ('float64', 4),
    'controlType': ('int32', 1), 'curve': ('float64', 4), 'data': ('binary', 8),
}
CSV_FIELDS = ('mapping_index', 'record', 'module_uuid', 'control_id', 'target_status',
              'cc', 'message_channel', 'message_value', 'message_hex',
              'min_raw', 'max_raw', 'curve_raw', 'evidence')
UUID = re.compile(r'[0-9a-fA-F]{32}')


def _data_field(mapping):
    """Validate the complete observed host shape before accessing any payload."""
    if (not isinstance(mapping, dict)
            or not isinstance(mapping.get('record'), str)
            or not re.fullmatch(r'c_[0-9]+', mapping['record'])
            or mapping.get('uninterpreted_children') != []):
        return None
    raw = mapping.get('raw_fields')
    if not isinstance(raw, list) or len(raw) != len(FIELDS):
        return None
    fields = {}
    for prop in raw:
        if not isinstance(prop, dict) or not isinstance(prop.get('name'), str):
            return None
        name = prop['name']
        if (name not in FIELDS or name in fields or prop.get('decoded') is not True
                or type(prop.get('type_tag')) is not int
                or (prop.get('type'), prop.get('type_tag')) != FIELDS[name]):
            return None
        fields[name] = prop.get('value')
    uid, control = fields['moduleUUID'], fields['controlName']
    if (not isinstance(uid, str) or not UUID.fullmatch(uid)
            or not isinstance(control, str) or not control
            or type(fields['controlType']) is not int or fields['controlType'] != 1
            or mapping.get('module_uuid') != uid.lower()
            or mapping.get('control_id') != control
            or type(mapping.get('control_type_raw')) is not int
            or mapping['control_type_raw'] != 1):
        return None
    for field, projected in (('controller_min', 'min_raw'),
                             ('controller_max', 'max_raw'), ('curve', 'curve_raw')):
        value = fields[field]
        if (type(value) is not float or not math.isfinite(value)
                or type(mapping.get(projected)) is not float
                or mapping[projected] != value):
            return None
    blob = fields['data']
    if (not isinstance(blob, dict) or type(blob.get('bytes')) is not int
            or blob['bytes'] != 3 or type(blob.get('payload_offset')) is not int
            or blob['payload_offset'] < 0 or not isinstance(blob.get('sha256'), str)
            or not re.fullmatch(r'[0-9a-f]{64}', blob['sha256'])):
        return None
    return blob


def _message(payload):
    # Channel Mode messages (CC 120..127), other status bytes, and non-7-bit
    # data are deliberately outside this witnessed CC implementation subset.
    if (len(payload) != 3 or not 0xb0 <= payload[0] <= 0xbf
            or payload[1] >= 120 or payload[2] >= 128):
        return None
    return {'message_hex': payload.hex(), 'channel': (payload[0] & 15) + 1,
            'cc': payload[1], 'message_value': payload[2]}


def read_midi_cc(mapping, raw):
    blob = _data_field(mapping)
    if blob is None or blob['payload_offset'] + 3 > len(raw):
        return None
    start = blob['payload_offset']
    payload = raw[start:start + 3]
    if hashlib.sha256(payload).hexdigest() != blob['sha256']:
        return None
    return _message(payload)


def valid_cached_mapping(mapping):
    """Reject stale or inconsistent MIDI projections instead of trusting a cache."""
    if mapping.get('kind') != 'midi-cc':
        return 'midi_message' not in mapping
    blob = _data_field(mapping)
    message = mapping.get('midi_message')
    if (blob is None or not isinstance(message, dict)
            or set(message) != {'message_hex', 'channel', 'cc', 'message_value'}
            or not isinstance(message['message_hex'], str)
            or not re.fullmatch(r'[0-9a-f]{6}', message['message_hex'])
            or any(type(message[k]) is not int for k in ('channel', 'cc', 'message_value'))):
        return False
    payload = bytes.fromhex(message['message_hex'])
    return (hashlib.sha256(payload).hexdigest() == blob['sha256']
            and _message(payload) == message)


def midi_rows(state):
    for index, mapping in enumerate(state['mappings']):
        if mapping['kind'] != 'midi-cc':
            continue
        message = mapping['midi_message']
        yield {'mapping_index': index,
               **{key: mapping[key] for key in ('record', 'module_uuid', 'control_id',
                    'target_status', 'min_raw', 'max_raw', 'curve_raw', 'evidence')},
               'cc': message['cc'], 'message_channel': message['channel'],
               'message_value': message['message_value'], 'message_hex': message['message_hex']}
