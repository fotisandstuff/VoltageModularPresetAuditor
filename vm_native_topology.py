"""Project native host records to the established topology schema."""
from collections import Counter
import hashlib
from pathlib import Path
import re

from vm_native import DEFAULT_MAX_BYTES, NativeError, cabinets, modules, read_asset

UUID = re.compile(r'[0-9a-fA-F]{32}')


def _string(node, key):
    prop = node.prop(key)
    return prop.value if prop and prop.kind == 'utf8' and prop.decoded else None


def _integer(node, key):
    prop = node.prop(key)
    return prop.value if prop and prop.kind == 'int32' else None


def decode_asset(path: Path, *, max_bytes=DEFAULT_MAX_BYTES):
    result = {'relative_path':'', 'status':'unverified', 'bytes':None,
              'cabinets':[], 'modules':[], 'cables':[], 'buses':[],
              'bus_endpoints':[], 'issues':[], 'bus_declared_count':None,
              'bus_declared_counts':{}, 'mode':'saved-connections-only',
              'format_recognition':'unrecognized', 'connection_coverage':'unavailable',
              'unresolved_uuid_counts':{}, 'unresolved_uuid_evidence':{}, 'input_blake2b128':None}
    try:
        result['bytes'] = Path(path).stat().st_size
        asset = read_asset(path, max_bytes=max_bytes)
        result['input_blake2b128'] = hashlib.blake2b(asset.raw,digest_size=16).hexdigest()
        result['format_recognition'] = asset.format
        result['issues'].extend(asset.budget.issues)
        module_candidates = list(modules(asset))
        framed_ids = set()
        for cabinet_id, node in module_candidates:
            modtype, modid = _string(node, 'module-type'), _string(node, 'module-id')
            if modid and UUID.fullmatch(modid):
                framed_ids.add(modid.lower())
            if (not modtype or not modid or not UUID.fullmatch(modid)
                    or '/' not in modtype or len(modtype) > 300):
                result['issues'].append(f'Unverified module record at byte {node.start}')
                continue
            item = {'id':modid.lower(), 'type':modtype, 'cabinet':cabinet_id,
                    'record':node.name, 'x':_integer(node,'module-locationX'),
                    'width':_integer(node,'module-width'),
                    'system':modtype.startswith('voltage/system/'), 'confidence':'high'}
            result['modules'].append(item)
            for prop in node.properties:
                if prop.name.endswith('-busAssignment') and prop.kind == 'int32' and prop.value > 0:
                    result['bus_endpoints'].append({'module_id':item['id'],
                        'jack_or_control':prop.name[:-len('-busAssignment')],
                        'bus':prop.value, 'confidence':'medium', 'source':'saved busAssignment'})
        id_counts = Counter(m['id'] for m in result['modules'])
        ids = {k for k, count in id_counts.items() if count == 1}
        if any(count > 1 for count in id_counts.values()):
            result['issues'].append('Duplicate module UUIDs (ambiguous host structure)')
        for cid, _node in cabinets(asset):
            if any(not re.fullmatch(r'module_\d+',n.name) for n in _node.children):
                result['issues'].append(f'Unverified child in cabinet {cid}')
            members = [m for m in result['modules'] if m['cabinet'] == cid]
            result['cabinets'].append({'id':cid, 'module_instances':len(members),
                                       'system':bool(members) and all(m['system'] for m in members)})
        cable_parent = asset.root.child('cables')
        if cable_parent is None and asset.root.name in ('main','SavedCabinet'):
            result['issues'].append('Unverified cable layout: no cables section')
        if cable_parent and cable_parent.properties:
            result['issues'].append('Unverified cable section properties')
        unresolved = Counter()
        for node in cable_parent.children if cable_parent else ():
            if not re.fullmatch(r'cable_\d+', node.name) or node.children:
                result['issues'].append(f'Unverified cable record at byte {node.start}')
                continue
            j1, j2 = _string(node,'j1mod'), _string(node,'j2mod')
            if not j1 or not j2 or not UUID.fullmatch(j1) or not UUID.fullmatch(j2):
                result['issues'].append(f'Unverified cable at byte {node.start}')
                continue
            j1, j2 = j1.lower(), j2.lower()
            missing = [u for u in (j1,j2) if u not in ids]
            unresolved.update(missing)
            for uid in missing:
                reason = ('ambiguous-module-id' if id_counts[uid] > 1 else
                          'identity-record-not-decoded' if uid in framed_ids else 'unknown-or-opaque-reference')
                result['unresolved_uuid_evidence'][uid] = reason
            reasons = sorted({result['unresolved_uuid_evidence'][u] for u in missing})
            result['cables'].append({'record':node.name, 'module_a':j1, 'module_b':j2,
                'jack_a':_string(node,'mj1name') or '', 'jack_b':_string(node,'mj2name') or '',
                'jack_index_a':_integer(node,'j1mjindex'), 'jack_index_b':_integer(node,'j2mjindex'),
                'color':_string(node,'color'), 'endpoints_resolved':not missing,
                'unresolved_reason':'; '.join(reasons), 'direction':'unverified',
                'signal_type':'unverified', 'confidence':'partial' if missing else 'high'})
        result['unresolved_uuid_counts'] = dict(sorted(unresolved.items()))
        bus_parent = asset.root.child('busManager')
        if bus_parent:
            for prop in bus_parent.properties:
                match = re.fullmatch(r'buscount(\d+)',prop.name)
                if match and prop.kind == 'int32':
                    result['bus_declared_counts'][match.group(1)] = prop.value
            result['bus_declared_count'] = result['bus_declared_counts'].get('0')
            for group in bus_parent.children:
                match = re.fullmatch(r'bustype(\d+)',group.name)
                if not match:
                    continue
                group_id = int(match.group(1))
                for channel in group.children:
                    number = _integer(channel,'channel')
                    if number is not None and number >= 0:
                        result['buses'].append({'bus':number, 'name':_string(channel,'name') or f'Bus {number}',
                            'group':group_id, 'type':'not verified',
                            'source':'busManager/channel', 'confidence':'high'})
            result['buses'].sort(key=lambda b:(b['bus'],b['group']))
            for group_id, declared in result['bus_declared_counts'].items():
                recovered = {b['bus'] for b in result['buses'] if b['group'] == int(group_id)}
                if declared != len(recovered):
                    result['issues'].append(f'Bus-manager group {group_id} count differs from recovered named channels')
        busids = {b['bus'] for b in result['buses']}
        for endpoint in result['bus_endpoints']:
            # Compatibility field: numeric presence, not a proven group association.
            endpoint['bus_matched'] = endpoint['bus'] in busids
            endpoint['matching_groups'] = sorted({b['group'] for b in result['buses'] if b['bus'] == endpoint['bus']})
            endpoint['group_resolution'] = 'unverified'
        result['status'] = 'ok' if result['modules'] else 'unverified-no-modules'
        for cable in result['cables']:
            if not cable['endpoints_resolved']:
                result['issues'].append(f"Cable {cable['record']} references unknown/unparsed UUID")
        if result['bus_endpoints'] and not busids and asset.kind == 'preset':
            result['issues'].append('Bus assignments recovered, but bus manager names not decoded')
        result['connection_coverage'] = ('unavailable' if result['status'] != 'ok' else
            'partial' if unresolved or result['issues'] else 'complete')
    except NativeError as exc:
        result['status'] = exc.status
        result['issues'].append(str(exc) + '; dependency auditing is unaffected')
    except OSError as exc:
        result['status'] = 'read-error'
        result['issues'].append(str(exc))
    return result
