"""Evidence-aware current state and witnessed DAW assignment inventory.

MIDI CC and embedded Variations use witnessed native layouts. Other shapes stay
unverified. Cross-file comparisons do not establish a Variation relationship.
"""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import ExitStack
import csv
import gzip
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import zlib

from vm_native import (Blob, CACHE_MAX_BYTES, CACHE_MAX_COMPRESSED, DEFAULT_MAX_BYTES,
                       NativeError, inflate_cache, modules, read_asset)
from vm_perform import CSV_FIELDS as PERFORM_CSV_FIELDS, candidate_rows, with_perform_candidates
from vm_midi import CSV_FIELDS as MIDI_CSV_FIELDS, midi_rows, read_midi_cc, valid_cached_mapping
from vm_variations import (SNAPSHOT_CSV_FIELDS, FIELD_CSV_FIELDS, compact_variations,
                           field_rows, read_variations, snapshot_rows, valid_cached_variations)

SCHEMA = 'voltage-state/0.7.1-preview.6'
CACHE_REV = 'state-framed-preview6-variations-1'
HTML_DETAILS_MAX_BYTES = 16 * 1024 * 1024
OUTPUTS = ('state.json.gz', 'state_report.html', 'state_summary.csv', 'state_modules.csv',
           'state_perform.csv', 'state_mappings.csv', 'state_perform_mappings.csv.gz',
           'state_midi_mappings.csv.gz',
           'state_variation_snapshots.csv.gz',
           'state_opaque.csv', 'state_variations.csv', 'state_issues.csv')
DETAIL_OUTPUTS = ('state_controls.csv', 'state_variation_fields.csv.gz')
ALL_OUTPUTS = (*OUTPUTS, *DETAIL_OUTPUTS, 'state.json', 'state_perform_mappings.csv',
               'state_midi_mappings.csv', 'report_storage.json',
               'state_variation_snapshots.csv', 'state_variation_fields.csv',
               *(name+'.gz' for name in (*OUTPUTS, *DETAIL_OUTPUTS) if name.endswith('.csv')))
MODULE_METADATA = {'module-type', 'module-id', 'module-locationX', 'module-width',
                   'bVariationsAffectThisModule', 'bypassed'}
UUID = re.compile(r'[0-9a-fA-F]{32}')
DAW_FIELDS = {'moduleUUID','controlName','controller_min','controller_max',
              'controlType','curve','autoParamIndex','autoParamName'}


def _flag(node, name):
    prop = node.prop(name)
    return prop.value if prop and prop.kind == 'bool' else None


def _typed(node, name, kinds):
    prop = node.prop(name)
    return prop.value if prop and prop.kind in kinds and prop.decoded else None


def _empty():
    return {'status':'unverified', 'format_recognition':'unrecognized', 'file_bytes':None,
            'modules':[], 'controls':[], 'perform':[], 'mappings':[], 'opaque':[], 'issues':[],
            'variation_count':None, 'variations':[], 'unknown_sections':[],
            'envelope':None, 'input_blake2b128':None,
            'coverage':{'current_fields':'unavailable', 'variation_flags':'unavailable',
                        'variation_snapshots':'unverified-layout', 'controller_mappings':'unavailable',
                        'daw_automation':'unavailable', 'midi_cc':'unverified-layout',
                        'perform_mappings':'unverified-layout', 'perform_labels':'unavailable'},
            'scope':'saved module fields only; private/runtime/global state is not interpreted'}


def decode_state(path: Path, *, max_bytes=DEFAULT_MAX_BYTES):
    result = _empty()
    try:
        result['file_bytes'] = Path(path).stat().st_size
        asset = read_asset(path, max_bytes=max_bytes)
        result['input_blake2b128'] = hashlib.blake2b(asset.raw,digest_size=16).hexdigest()
        result['format_recognition'] = asset.format
        if asset.wrapper:
            result['envelope'] = {'name':asset.wrapper.name,
                                  'fields':[p.record() for p in asset.wrapper.properties]}
        result['issues'].extend(asset.budget.issues)
        host_modules = list(modules(asset))
        for cabinet, node in host_modules:
            mid = _typed(node,'module-id',('utf8',))
            mtype = _typed(node,'module-type',('utf8',))
            if not mid or not UUID.fullmatch(mid) or not mtype or '/' not in mtype:
                result['issues'].append(f'Unverified module identity at byte {node.start}')
                continue
            mid = mid.lower()
            result['modules'].append({'module_uuid':mid, 'module_type':mtype, 'cabinet':cabinet,
                'record':node.name, 'offset':node.start, 'system':mtype.startswith('voltage/system/'),
                'variations_affect':_flag(node,'bVariationsAffectThisModule'),
                'bypassed':_flag(node,'bypassed'), 'source':'parent-scoped native module',
                'nested_records':[{'name':c.name,'offset':c.start,'end':c.end,
                    'sha256':hashlib.sha256(memoryview(asset.raw)[c.start:c.end]).hexdigest(),
                    'interpretation':'nested module record; not interpreted as a host control'} for c in node.children]})
            for prop in node.properties:
                if prop.name in MODULE_METADATA or prop.name.endswith('-busAssignment'):
                    continue
                if isinstance(prop.value, Blob):
                    result['opaque'].append({'module_uuid':mid,'field':prop.name,
                        'type_tag':prop.tag, 'offset':prop.start, **prop.value.record(),
                        'interpretation':'opaque bytes; semantics unverified'})
                else:
                    result['controls'].append({'module_uuid':mid,'control_id':prop.name,
                        'type':prop.kind,'type_tag':prop.tag, 'value':prop.value,
                        'raw_hex':prop.raw_hex, 'encoded_sha256':prop.encoded_sha256,
                        'decoded':prop.decoded, 'offset':prop.start,
                        'interpretation':'host-control-candidate',
                        'evidence':'scalar field directly on native module; control role not independently verified'})
        counts = Counter(m['module_uuid'] for m in result['modules'])
        if any(n > 1 for n in counts.values()):
            result['issues'].append('Duplicate module UUIDs; target resolution is ambiguous')
        controls = {(c['module_uuid'],c['control_id']):c for c in result['controls']}
        mapping_section = asset.root.child('controllerMappings')
        if mapping_section is not None:
            if not mapping_section.properties and not mapping_section.children:
                result['coverage']['controller_mappings'] = 'confirmed-empty'
                result['coverage']['daw_automation'] = 'confirmed-empty'
            else:
                result['coverage']['controller_mappings'] = 'observed'
                result['coverage']['daw_automation'] = 'observed'
                if mapping_section.properties:
                    result['coverage']['controller_mappings'] = 'partial'
                    result['issues'].append('Uninterpreted properties on controllerMappings section')
                for node in mapping_section.children:
                    raw_fields = [p.record() for p in node.properties]
                    mid = _typed(node,'moduleUUID',('utf8',))
                    control = _typed(node,'controlName',('utf8',))
                    raw_type = _typed(node,'controlType',('int32',))
                    auto_index = _typed(node,'autoParamIndex',('int32',))
                    auto_name = _typed(node,'autoParamName',('utf8',))
                    lo = _typed(node,'controller_min',('float64',))
                    hi = _typed(node,'controller_max',('float64',))
                    curve = _typed(node,'curve',('float64',))
                    is_daw = (raw_type == 4 and auto_index is not None and auto_index >= 0
                              and auto_name is not None and mid is not None and UUID.fullmatch(mid)
                              and control is not None and lo is not None and hi is not None
                              and curve is not None and re.fullmatch(r'c_\d+',node.name)
                              and {p.name for p in node.properties} == DAW_FIELDS
                              and not node.children)
                    uid = mid.lower() if mid and UUID.fullmatch(mid) else mid
                    target_status = ('unverified-reference' if not uid or not UUID.fullmatch(uid) else
                        'ambiguous-module-id' if counts[uid] > 1 else
                        'unresolved-module-id' if not counts[uid] else
                        'resolved-module-and-saved-control' if (uid,control) in controls else
                        'resolved-module-control-not-saved')
                    mapping = {'record':node.name,'offset':node.start,
                        'kind':'daw-automation' if is_daw else 'unverified-mapping',
                        'module_uuid':uid,'control_id':control,'target_status':target_status,
                        'control_type_raw':raw_type,'auto_param_index_raw':auto_index,
                        'auto_param_name':auto_name,'min_raw':lo,'max_raw':hi,
                        'reversed_range':lo > hi if lo is not None and hi is not None else None,
                        'curve_raw':curve,
                        'slot_numbering':'raw saved index; UI numbering not generalized',
                        'evidence':'user-confirmed VST3 automation fixture' if is_daw else 'typed fields only',
                        'raw_fields':raw_fields,
                        'uninterpreted_children':[{'name':c.name,'offset':c.start,'end':c.end,
                            'sha256':hashlib.sha256(memoryview(asset.raw)[c.start:c.end]).hexdigest()}
                            for c in node.children]}
                    message = read_midi_cc(mapping, asset.raw) if not is_daw else None
                    if message is not None:
                        mapping.update(kind='midi-cc', midi_message=message,
                            slot_numbering='not applicable; saved MIDI CC number and message channel',
                            evidence='controlled native MIDI Learn fixtures; saved message only')
                    result['mappings'].append(mapping)
                    if not is_daw and message is None:
                        result['coverage']['controller_mappings'] = 'partial'
                        result['coverage']['daw_automation'] = 'partial'
                        result['issues'].append(f'Mapping {node.name} has an unverified layout/type')
                    elif (uid,control) in controls and counts[uid] == 1:
                        controls[(uid,control)]['interpretation'] = 'mapped-host-control'
                        controls[(uid,control)]['evidence'] = ('native automation controlName matches module field'
                            if is_daw else 'native MIDI controlName matches module field')
                    if target_status not in ('resolved-module-and-saved-control','resolved-module-control-not-saved'):
                        result['issues'].append(f'Mapping {node.name}: {target_status}; ownership is not inferred')
                if any(m['kind'] == 'midi-cc' for m in result['mappings']):
                    result['coverage']['midi_cc'] = ('partial' if any(
                        m['kind'] == 'unverified-mapping' for m in result['mappings']) else 'observed')
        perform = asset.root.child('performanceNames')
        if perform is not None:
            seen = set()
            for kind, prefix, total in (('knob','knobText',9),('button','buttonText',4)):
                for index in range(1,total+1):
                    key = f'{prefix}{index}'
                    label = perform.prop(key)
                    value = perform.prop(key+'-value')
                    if label is None and value is None:
                        continue
                    seen.update((key,key+'-value'))
                    result['perform'].append({'kind':kind,'index':index,'label_field':key,
                        'label':label.value if label and label.kind == 'utf8' else None,
                        'saved_value':value.value if value and value.kind == 'float64' and value.decoded else None,
                        'raw_hex':value.raw_hex if value else '',
                        'offset':label.start if label else value.start,
                        'mapping_status':'labels/values do not establish destinations'})
            result['coverage']['perform_labels'] = ('observed' if len(result['perform']) == 13
                and all(p['label'] is not None and p['saved_value'] is not None for p in result['perform'])
                and all(p.name in seen for p in perform.properties) and not perform.children else 'partial')
        else:
            result['coverage']['perform_labels'] = 'not-present-in-envelope'
        known = {'busManager','cabinets','cables','controllerMappings','performanceNames'} if asset.kind == 'preset' else {'cabinet','cables'}
        result['coverage']['variation_snapshots'] = 'not-observed-format-unverified'
        if read_variations(asset, result):
            known.add('snapshots')
        result['unknown_sections'] = [{'name':n.name,'offset':n.start,'end':n.end,
                                      'sha256':hashlib.sha256(memoryview(asset.raw)[n.start:n.end]).hexdigest()}
                                      for n in asset.root.children if n.name not in known]
        if result['unknown_sections']:
            result['issues'].append('Uninterpreted host sections retained; unsupported layouts remain unverified'
                if 'snapshots' in known else 'Uninterpreted host sections retained; variation semantics remain unverified')
        result['coverage']['variation_flags'] = ('observed' if result['modules']
            and all(m['variations_affect'] is not None for m in result['modules']) else 'partial')
        result['coverage']['current_fields'] = ('observed' if len(result['modules']) == len(host_modules)
            and result['modules'] and not asset.budget.issues and not any(n>1 for n in counts.values()) else 'partial')
        result['status'] = 'ok' if result['modules'] else 'unverified-no-modules'
    except NativeError as exc:
        # No partial graph can be mistaken for a fully read asset.
        result = {**_empty(), 'status':exc.status, 'file_bytes':result['file_bytes'], 'issues':[str(exc)]}
    except OSError as exc:
        result['status'] = 'read-error'
        result['issues'].append(str(exc))
    return result


def compare_visible_states(left, right):
    """Compare provided saves only; never infer a host variation relationship."""
    valid = all(s['status']=='ok' and s['coverage']['current_fields']=='observed' for s in (left,right))
    def index(s):
        return {(c['module_uuid'],c['control_id']):c for c in s['controls']}
    a,b=index(left),index(right)
    changes=[]
    for key in sorted(set(a)|set(b)):
        x,y=a.get(key),b.get(key)
        if x is None or y is None or x['encoded_sha256'] != y['encoded_sha256']:
            changes.append({'module_uuid':key[0],'control_id':key[1],
                            'change':'added' if x is None else 'removed' if y is None else 'changed',
                            'before':x,'after':y})
    ma={m['module_uuid']:m for m in left['modules']};mb={m['module_uuid']:m for m in right['modules']}
    flags=[]
    for uid in sorted(set(ma)&set(mb)):
        for key in ('module_type','variations_affect','bypassed'):
            if ma[uid][key]!=mb[uid][key]:flags.append({'module_uuid':uid,'field':key,'before':ma[uid][key],'after':mb[uid][key]})
    oa={(x['module_uuid'],x['field']):x['sha256'] for x in left['opaque']}
    ob={(x['module_uuid'],x['field']):x['sha256'] for x in right['opaque']}
    return {'kind':'explicit-cross-file-comparison','coverage':'observed-fields' if valid else 'partial',
            'added_modules':sorted(set(mb)-set(ma)), 'removed_modules':sorted(set(ma)-set(mb)),
            'field_changes':changes,'module_flag_changes':flags,
            'opaque_changes':[{'module_uuid':key[0],'field':key[1],'before_sha256':oa.get(key),'after_sha256':ob.get(key)}
                              for key in sorted(set(oa)|set(ob)) if oa.get(key)!=ob.get(key)],
            'identical_visible_module_fields':valid and not changes and not flags and set(ma)==set(mb),
            'statement':'Compares visible module fields only; wiring, mappings, Perform state, private/runtime state and sound equivalence are separate.'}


def _valid_state(item):
    if not isinstance(item,dict) or not isinstance(item.get('status'),str) or not isinstance(item.get('coverage'),dict):
        return False
    required={'modules':('module_uuid','module_type','variations_affect','bypassed','system'),
              'controls':('module_uuid','control_id','value','encoded_sha256'),
              'perform':('kind','index','label','saved_value'),
              'mappings':('record','kind','target_status','raw_fields'),
              'opaque':('module_uuid','field','bytes','sha256'), 'issues':()}
    for field,keys in required.items():
        if not isinstance(item.get(field),list):return False
        if field=='issues':
            if not all(isinstance(x,str) for x in item[field]):return False
        elif not all(isinstance(x,dict) and all(k in x for k in keys) for x in item[field]):return False
    if not all(isinstance(item['coverage'].get(k),str) for k in _empty()['coverage']):return False
    if not all(isinstance(m['module_uuid'],str) and isinstance(m['module_type'],str)
               and type(m['system']) is bool and all(m[k] is None or type(m[k]) is bool
                   for k in ('variations_affect','bypassed')) for m in item['modules']):return False
    if not all(isinstance(c.get('control_id'),str) and isinstance(c.get('module_uuid'),str)
               and isinstance(c.get('type'),str) and isinstance(c.get('interpretation'),str)
               and isinstance(c.get('encoded_sha256'),str) for c in item['controls']):return False
    if not all(isinstance(m.get('raw_fields'),list) and all(k in m for k in
               ('module_uuid','control_id','auto_param_index_raw','min_raw','max_raw'))
               for m in item['mappings']):return False
    if not all(valid_cached_mapping(m) for m in item['mappings']):return False
    if not valid_cached_variations(item):return False
    return all(k in item for k in ('file_bytes','variation_count','format_recognition','input_blake2b128'))


class StateCache:
    def __init__(self,out_dir,scan_cache,max_bytes):
        self.scan_cache,self.max_bytes=scan_cache,max_bytes
        self.hits=self.misses=0
        self.db=None
        if scan_cache and scan_cache.enabled:
            try:
                self.db=sqlite3.connect(out_dir/'state_cache.sqlite3')
                self.db.execute('CREATE TABLE IF NOT EXISTS state_cache (name TEXT PRIMARY KEY,digest TEXT,rev TEXT,payload BLOB)')
            except (OSError,sqlite3.Error):self.close()

    def key(self,path):
        name,stamp=self.scan_cache._key_and_stamp(path)
        return name,stamp['blake2b128']+':'+str(self.max_bytes)

    def get(self,path):
        if self.db is None:return None
        try:
            name,digest=self.key(path)
            row=self.db.execute('SELECT payload FROM state_cache WHERE name=? AND digest=? AND rev=? AND length(payload)<=?',
                                (name,digest,CACHE_REV,CACHE_MAX_COMPRESSED)).fetchone()
            if row:
                item=json.loads(inflate_cache(row[0]))
                if _valid_state(item):self.hits+=1;return item
        except (ValueError,TypeError,RecursionError,OSError,sqlite3.Error,zlib.error):pass
        self.misses+=1
        return None

    def put(self,path,item):
        if self.db is None:return
        try:
            name,digest=self.key(path)
            if item.get('input_blake2b128') and digest.split(':')[0] != item['input_blake2b128']:
                return  # Asset changed between reading and cache publication.
            raw=json.dumps(item,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode('utf-8')
            if len(raw)>CACHE_MAX_BYTES:return
            packed=zlib.compress(raw,5)
            if len(packed)>CACHE_MAX_COMPRESSED:return
            self.db.execute('INSERT OR REPLACE INTO state_cache VALUES (?,?,?,?)',(name,digest,CACHE_REV,packed))
        except (ValueError,TypeError,OSError,sqlite3.Error):pass

    def close(self):
        if self.db is not None:
            try:self.db.commit();self.db.close()
            except sqlite3.Error:pass
            self.db=None


def _csv(path,fields,rows):
    with path.open('w',encoding='utf-8-sig',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=fields,extrasaction='ignore');writer.writeheader()
        for row in rows:
            writer.writerow({k:json.dumps(v,ensure_ascii=False,allow_nan=False) if isinstance(v,(list,dict)) else v
                             for k,v in row.items()})


def write_state_reports(out_dir,root,paths,*,max_bytes=DEFAULT_MAX_BYTES,scan_cache=None,ui_css='',ui_js='',detailed_csv=False):
    out_dir=Path(out_dir);root=Path(root)
    # Once exports are regenerated, old compaction hashes no longer describe them.
    # Invalidate before the first write, including when a later export step fails.
    (out_dir/'report_storage.json').unlink(missing_ok=True)
    # Stream exact rows, retaining only small summaries and a bounded HTML preview.
    # Large libraries must not retain every module scalar from every asset in RAM.
    details={};summaries=[];preview_bytes=0;cache=StateCache(out_dir,scan_cache,max_bytes)
    layouts={
        'modules':['module_uuid','module_type','cabinet','record','offset','system','variations_affect','bypassed','source','nested_records'],
        'controls':['module_uuid','control_id','type','type_tag','value','raw_hex','encoded_sha256','decoded','offset','interpretation','evidence'],
        'perform':['kind','index','label_field','label','saved_value','raw_hex','offset','mapping_status'],
        'mappings':['record','offset','kind','module_uuid','control_id','target_status','control_type_raw','auto_param_index_raw','auto_param_name','min_raw','max_raw','reversed_range','curve_raw','slot_numbering','evidence','raw_fields','uninterpreted_children'],
        'opaque':['module_uuid','field','type_tag','offset','payload_offset','bytes','sha256','interpretation']}
    if not detailed_csv:
        del layouts['controls']
        layouts['modules'].remove('nested_records')
        for key in ('raw_fields','uninterpreted_children'):
            layouts['mappings'].remove(key)
    with ExitStack() as stack:
        stack.callback(cache.close)
        writers={}
        for field,fields in {**layouts,'variations':['count','coverage'],'issues':['status','issue']}.items():
            stream=stack.enter_context((out_dir/f'state_{field}.csv').open('w',encoding='utf-8-sig',newline=''))
            writers[field]=csv.DictWriter(stream,fieldnames=['relative_path',*fields],extrasaction='ignore')
            writers[field].writeheader()
        perform_csv=stack.enter_context(gzip.open(out_dir/'state_perform_mappings.csv.gz','wt',
                                                  encoding='utf-8-sig',newline='',compresslevel=6))
        perform_writer=csv.DictWriter(perform_csv,fieldnames=['relative_path',*PERFORM_CSV_FIELDS])
        perform_writer.writeheader()
        midi_csv=stack.enter_context(gzip.open(out_dir/'state_midi_mappings.csv.gz','wt',
                                               encoding='utf-8-sig',newline='',compresslevel=6))
        midi_writer=csv.DictWriter(midi_csv,fieldnames=['relative_path',*MIDI_CSV_FIELDS])
        midi_writer.writeheader()
        variation_writers={}
        for name,fields in (('snapshots',SNAPSHOT_CSV_FIELDS),('fields',FIELD_CSV_FIELDS)):
            if name=='fields' and not detailed_csv:
                continue
            stream=stack.enter_context(gzip.open(out_dir/f'state_variation_{name}.csv.gz','wt',
                encoding='utf-8-sig',newline='',compresslevel=6))
            variation_writers[name]=csv.DictWriter(stream,fieldnames=['relative_path',*fields])
            variation_writers[name].writeheader()
        native_json=stack.enter_context(gzip.open(out_dir/'state.json.gz','wt',encoding='utf-8',compresslevel=6))
        native_json.write('{"schema":'+json.dumps(SCHEMA)+',"assets":{')
        for n,path in enumerate(paths,1):
            rel=path.relative_to(root).as_posix()
            try:
                state=cache.get(path)
                if state is None:state=decode_state(path,max_bytes=max_bytes);cache.put(path,state)
            except Exception as exc:
                state=_empty();state.update(status='decode-error',issues=[f'{type(exc).__name__}: {str(exc)[:200]}'])
            # Derived view only: preserve raw decoder results and reusable cache payloads.
            state=with_perform_candidates(state)
            if n>1:native_json.write(',')
            native_json.write(json.dumps(rel,ensure_ascii=False)+':')
            json.dump(state,native_json,ensure_ascii=False,separators=(',',':'),allow_nan=False)
            for field in layouts:
                for row in state[field]:
                    writers[field].writerow({'relative_path':rel,**{
                        k:json.dumps(v,ensure_ascii=False,allow_nan=False) if isinstance(v,(list,dict)) else v
                        for k,v in row.items() if k in layouts[field]}})
            for row in candidate_rows(state):
                perform_writer.writerow({'relative_path':rel,**row})
            for row in midi_rows(state):
                midi_writer.writerow({'relative_path':rel,**row})
            for name,rows in (('snapshots',snapshot_rows(state)),('fields',field_rows(state))):
                if name not in variation_writers:
                    continue
                for row in rows:
                    variation_writers[name].writerow({'relative_path':rel,**{
                        k:json.dumps(v,ensure_ascii=False,allow_nan=False) if isinstance(v,(dict,list)) else v
                        for k,v in row.items()}})
            writers['variations'].writerow({'relative_path':rel,'count':state['variation_count'],
                                           'coverage':state['coverage']['variation_snapshots']})
            for issue in state['issues']:
                writers['issues'].writerow({'relative_path':rel,'status':state['status'],'issue':issue})
            detail=_compact_detail(state)
            size=len(json.dumps(detail,ensure_ascii=False).encode('utf-8'))
            if size <= HTML_DETAILS_MAX_BYTES-preview_bytes:
                details[rel]=detail;preview_bytes+=size
            else:
                details[rel]={'coverage':state['coverage'],'preview_omitted':True}
            summaries.append({'relative_path':rel,'status':state['status'],'file_bytes':state['file_bytes'],
                'module_instances':len(state['modules']),'saved_control_candidates':len(state['controls']),
                'perform_controls':len(state['perform']), 'daw_mappings':sum(m['kind']=='daw-automation' for m in state['mappings']),
                'midi_cc_mappings':sum(m['kind']=='midi-cc' for m in state['mappings']),
                'perform_mapping_candidates':len(state['perform_mapping_candidates']),
                'perform_native_layout_matches':sum(c['layout_evidence']=='native-fixture-shape'
                    for c in state['perform_mapping_candidates']),
                'perform_source_links_unresolved':sum(c['source_status']!='matched-saved-perform-control'
                    for c in state['perform_mapping_candidates']),
                'unverified_mappings':sum(m['kind']=='unverified-mapping' for m in state['mappings']),
                'opaque_blocks':len(state['opaque']),'variation_count':state['variation_count'],
                'variation_coverage':state['coverage']['variation_snapshots'],'issues':len(state['issues'])})
            if n%500==0:print(f'  saved state {n}/{len(paths)}',flush=True)
        totals={'asset_count':len(summaries),'decoded':sum(s['status']=='ok' for s in summaries),
            'daw_mappings':sum(s['daw_mappings'] for s in summaries),
            'midi_cc_mappings':sum(s['midi_cc_mappings'] for s in summaries),
            'perform_mapping_candidates':sum(s['perform_mapping_candidates'] for s in summaries),
            'perform_native_layout_matches':sum(s['perform_native_layout_matches'] for s in summaries),
            'perform_source_links_unresolved':sum(s['perform_source_links_unresolved'] for s in summaries),
            'unverified_mappings':sum(s['unverified_mappings'] for s in summaries),
            'saved_control_candidates':sum(s['saved_control_candidates'] for s in summaries),
            'opaque_blocks':sum(s['opaque_blocks'] for s in summaries),
            'native_variation_assets':sum(s['variation_count'] is not None for s in summaries),
            'native_variations':sum(s['variation_count'] or 0 for s in summaries),
            'skipped_large':sum(s['status']=='skipped-size-limit' for s in summaries),
            'state_cache_hits':cache.hits,'state_cache_misses':cache.misses,
            'html_details_omitted':sum(bool(d.get('preview_omitted')) for d in details.values()),
            'detail_file':'state.json.gz','detailed_csv':detailed_csv,
            'perform_candidate_file':'state_perform_mappings.csv.gz',
            'midi_mapping_file':'state_midi_mappings.csv.gz',
            'midi_interpretation':'saved CC message and target; channel filtering/controller mode/runtime unverified',
            'perform_candidate_interpretation':'saved reference layouts; role/slot inferred; runtime unverified',
            'perform_layout_evidence':'with-curve shape witnessed in native Perform fixtures; other shapes audit-only',
            'variation_snapshot_layout':'native-snapshots-module-fields',
            'variation_snapshot_file':'state_variation_snapshots.csv.gz',
            'variation_field_file':'state_variation_fields.csv.gz' if detailed_csv else None,
            'variation_interpretation':'saved snapshot records; active record link inferred; recall/private state unverified',
            'midi_cc_layout':'controlled-native-seven-field-cc-message',
            'perform_mapping_layout':'unverified'}
        native_json.write('},"coverage":')
        json.dump(totals,native_json,ensure_ascii=False,separators=(',',':'),allow_nan=False)
        native_json.write('}')
    _csv(out_dir/'state_summary.csv',list(summaries[0]) if summaries else ['relative_path'],summaries)
    _dashboard(out_dir/'state_report.html',summaries,details,ui_css,ui_js)
    keep=set(OUTPUTS) | (set(DETAIL_OUTPUTS) if detailed_csv else set())
    for name in set(ALL_OUTPUTS)-keep:
        (out_dir/name).unlink(missing_ok=True)
    return totals


def _compact_detail(s):
    # Display a compact subset. Exact values, offsets, and hashes remain in JSON/CSV.
    return {'coverage':s['coverage'],'modules':[{k:v for k,v in m.items() if k!='nested_records'} for m in s['modules']],
        'controls':[[c['module_uuid'],c['control_id'],c['type'],str(c['value'])[:160],c['interpretation']] for c in s['controls'][:1000]],
        'perform':[{k:p.get(k) for k in ('kind','index','label','saved_value')} for p in s['perform']],
        'mappings':[{**{k:m.get(k) for k in ('kind','module_uuid','control_id','auto_param_index_raw',
            'min_raw','max_raw','curve_raw','target_status')},
            **({'midi_message':m['midi_message']} if 'midi_message' in m else {})} for m in s['mappings']],
        'perform_mapping_candidates':s['perform_mapping_candidates'],
        'opaque':s['opaque'],'issues':s['issues'],**compact_variations(s)}


def _dashboard(path,summary,detail,ui_css,ui_js):
    payload=json.dumps({'summary':summary,'details':detail},ensure_ascii=False,allow_nan=False).replace('<','\\u003c').replace('>','\\u003e').replace('&','\\u0026')
    page=r'''<!doctype html><html lang="en" data-theme="auto"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Voltage Modular saved state · v0.7.1 Offline</title>
<style>body{font:15px system-ui,Segoe UI,sans-serif}table{border-collapse:collapse;width:100%}th,td{padding:8px;text-align:left;border-bottom:1px solid var(--vm-border,#ccc)}.state-scroll{overflow:auto;max-height:60vh}input,select{font:inherit;padding:8px;max-width:100%;color:var(--vm-text);background:var(--vm-surface);border:1px solid var(--vm-border)}td{overflow-wrap:anywhere}pre{white-space:pre-wrap}.state-note{color:var(--vm-muted)}__CSS__</style></head><body>
<h1>Voltage Modular · Saved state</h1><p>v0.7.1 Offline · Saved evidence. <a href="report.html">Dependency report</a></p>
<p class="state-note">Complete evidence: <a href="state.json.gz">state.json.gz</a>. All Perform candidates: <a href="state_perform_mappings.csv.gz">state_perform_mappings.csv.gz</a>. MIDI CC mappings: <a href="state_midi_mappings.csv.gz">state_midi_mappings.csv.gz</a>. Extract compressed files with 7-Zip. Variation inventory: <a href="state_variation_snapshots.csv.gz">state_variation_snapshots.csv.gz</a>. Complete saved Variation fields are in state.json.gz. The optional --state-detail-csv switch also writes state_variation_fields.csv.gz. Full current-control CSV detail is optional.</p>
<p class="state-note">DAW assignments use the witnessed native layout. Perform candidates show saved controller names, targets and ranges. The layout evidence column distinguishes shapes witnessed in native Perform fixtures from audit-only shapes; source-slot links remain inferred and runtime behavior is unverified. They remain included in unverified mapping counts. MIDI CC rows show saved messages and targets from the witnessed native layout; channel filtering, controller mode and runtime behavior remain unverified. Native Variation records retain saved names, IDs, module references and typed values. The active integer is saved evidence; its match to a record suffix is a candidate, with UI numbering and runtime selection unverified. Snapshot references are recorded separately from current module dependencies. Module Variation flags do not erase stored snapshot values. Module fields are control candidates unless a confirmed mapping establishes their role. Private bytes are summarized by size and hash.</p>
<h2>Asset inventory</h2><p><label>Filter assets <input id="filter" type="search"></label> <label><input id="perform-only" type="checkbox"> With Perform candidates</label> <label><input id="midi-only" type="checkbox"> With MIDI CC mappings</label> <label><input id="variations-only" type="checkbox"> With native Variations</label> <span id="count"></span></p><div class="state-scroll"><table><thead><tr><th>Asset</th><th>Status</th><th>Modules</th><th>Saved fields</th><th>DAW mappings</th><th>MIDI CC mappings</th><th>Perform candidates</th><th>Opaque blocks</th><th>Native Variations</th></tr></thead><tbody id="inventory"></tbody></table></div>
<h2>Inspect one asset</h2><p><label>Asset <select id="asset"><option value="">Choose an asset</option></select></label></p><pre id="coverage"></pre><div id="detail"></div>
<script id="state-data" type="application/json">__DATA__</script><script>
(()=>{'use strict';const data=JSON.parse(document.getElementById('state-data').textContent),$=id=>document.getElementById(id);
function table(headers,rows){const wrap=document.createElement('div');wrap.className='state-scroll';const t=document.createElement('table'),head=document.createElement('thead'),hr=document.createElement('tr');for(const h of headers){const th=document.createElement('th');th.textContent=h;hr.append(th)}head.append(hr);t.append(head);const body=document.createElement('tbody');for(const row of rows){const tr=document.createElement('tr');for(const value of row){const td=document.createElement('td');td.textContent=value===null||value===undefined?'Unknown':String(value);tr.append(td)}body.append(tr)}t.append(body);wrap.append(t);return wrap}
function render(){const q=$('filter').value.toLowerCase(),rows=data.summary.filter(r=>r.relative_path.toLowerCase().includes(q)&&(!$('perform-only').checked||r.perform_mapping_candidates>0)&&(!$('midi-only').checked||r.midi_cc_mappings>0)&&(!$('variations-only').checked||r.variation_count>0));$('count').textContent=rows.length+' matching; showing '+Math.min(rows.length,500);$('inventory').textContent='';for(const r of rows.slice(0,500)){const tr=document.createElement('tr');for(const v of [r.relative_path,r.status,r.module_instances,r.saved_control_candidates,r.daw_mappings,r.midi_cc_mappings,r.perform_mapping_candidates,r.opaque_blocks,r.variation_count===null?'Unverified':r.variation_count]){const td=document.createElement('td');td.textContent=String(v);tr.append(td)}$('inventory').append(tr)}}
for(const r of data.summary){const option=document.createElement('option');option.value=r.relative_path;option.textContent=r.relative_path;$('asset').append(option)}
function section(label,headers,rows){const h=document.createElement('h3');h.textContent=label;$('detail').append(h,table(headers,rows))}
function performCandidates(s,names){section('Perform mapping candidates — runtime unverified',['Saved source','Layout evidence','Inferred slot','Saved label','Target module','Target control','Min','Max','Curve','Source link','Target status'],s.perform_mapping_candidates.map(c=>{const m=s.mappings[c.mapping_index],p=c.perform_entry_index===null?null:s.perform[c.perform_entry_index];return [c.controller_name_raw,c.layout_evidence==='native-fixture-shape'?'Matches native fixture':'Audit only',c.source_kind_inferred===null?null:c.source_kind_inferred+' '+c.source_index_inferred,p?.label,names.get(m.module_uuid)||m.module_uuid,m.control_id,m.min_raw,m.max_raw,m.curve_raw,c.source_status,m.target_status]}))}
function variationDetails(s,names){const v=s.variation_preview;if(!v)return;const note=document.createElement('p');note.className='state-note';note.textContent='Saved active index: '+v.active_snapshot_raw+'. Candidate record: '+(v.active_record_candidate??'none')+'. UI numbering and runtime selection unverified. Preview limits: 100 snapshots and 1,000 saved fields per asset; complete records are in the compressed exports.';$('detail').append(note);section('Native Variations — saved records',['Record','Name','Saved ID','Module records','Unresolved references','Saved fields','Opaque fields'],v.snapshots.map(r=>[r.record,r.name,r.id_raw,r.module_records,r.unresolved_module_records,r.saved_fields,r.opaque_fields]));section('Variation fields — saved values and opaque signatures',['Snapshot','Module','Reference status','Field','Type','Value / signature','Evidence'],v.fields.map(r=>[r[0],names.get(r[1])||r[1],...r.slice(2)]))}
$('asset').addEventListener('change',()=>{$('detail').textContent='';const s=data.details[$('asset').value];$('coverage').textContent=s?JSON.stringify(s.coverage,null,2):'';if(!s)return;if(s.preview_omitted){$('detail').textContent='Detail preview omitted to keep this large report responsive. Complete records are in state.json.gz (extract it with 7-Zip). Full control CSV export is optional.';return}const names=new Map(s.modules.map(m=>[m.module_uuid,m.module_type.split('/').pop()+' · '+m.module_uuid.slice(0,8)]));section('Module flags',['Module','UUID','Variations affect','Bypassed'],s.modules.map(m=>[m.module_type,m.module_uuid,m.variations_affect,m.bypassed]));performCandidates(s,names);variationDetails(s,names);section('MIDI CC mappings — saved messages',['CC','Message channel','Message value','Message hex','Target module','Target control','Min','Max','Curve','Target status'],s.mappings.filter(m=>m.kind==='midi-cc').map(m=>[m.midi_message.cc,m.midi_message.channel,m.midi_message.message_value,m.midi_message.message_hex,names.get(m.module_uuid)||m.module_uuid,m.control_id,m.min_raw,m.max_raw,m.curve_raw,m.target_status]));section('Mappings',['Kind','Module','Control','Raw index','Min','Max','Target status'],s.mappings.map(m=>[m.kind,names.get(m.module_uuid)||m.module_uuid,m.control_id,m.auto_param_index_raw,m.min_raw,m.max_raw,m.target_status]));section('Perform labels and values',['Kind','Index','Label','Saved value'],s.perform.map(p=>[p.kind,p.index,p.label,p.saved_value]));section('Saved module fields (first 1,000; text shortened for display)',['Module','Field','Type','Value','Interpretation'],s.controls.slice(0,1000).map(c=>[names.get(c[0])||c[0],...c.slice(1)]));section('Opaque state signatures',['Module','Field','Bytes','SHA-256'],s.opaque.map(o=>[names.get(o.module_uuid)||o.module_uuid,o.field,o.bytes,o.sha256]));if(s.issues.length){const p=document.createElement('pre');p.textContent=s.issues.join('\n');$('detail').append(p)}});$('filter').addEventListener('input',render);$('perform-only').addEventListener('change',render);$('midi-only').addEventListener('change',render);$('variations-only').addEventListener('change',render);render();})();
</script><script>__UIJS__</script></body></html>'''
    path.write_text(page.replace('__CSS__',ui_css).replace('__DATA__',payload).replace('__UIJS__',ui_js),encoding='utf-8')


def main():
    parser=argparse.ArgumentParser(description='Explicit saved-module-field comparison (not host Variations)')
    parser.add_argument('--compare',nargs=2,type=Path,required=True,metavar=('LEFT','RIGHT'))
    parser.add_argument('--out',type=Path,required=True)
    args=parser.parse_args()
    if (args.out.resolve() in {p.resolve() for p in args.compare} or
            (args.out.exists() and any(p.exists() and args.out.samefile(p) for p in args.compare))):
        parser.error('--out must not overwrite either input asset')
    a,b=(decode_state(p) for p in args.compare)
    result=compare_visible_states(a,b)
    result['files']=[str(p) for p in args.compare]
    args.out.write_text(json.dumps(result,ensure_ascii=False,indent=2,allow_nan=False),encoding='utf-8')
    print(args.out)
    return 0 if result['coverage']=='observed-fields' else 2


if __name__=='__main__':
    raise SystemExit(main())
