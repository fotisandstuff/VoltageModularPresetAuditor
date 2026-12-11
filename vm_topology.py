"""Read-only serialized structural inventory for Voltage Modular assets.

0.7.1 preview: native typed tree boundaries verified against real
voltagepreset examples. Graph edges are *undirected physical relationships*;
we do not infer signal flow, runtime code paths, MIDI/poly/mono cable type,
or internal Java module state from a jack's display name.
"""
from __future__ import annotations

import csv
import html
import json
import re
import sqlite3
import zlib
from collections import Counter, defaultdict
from pathlib import Path

TOPOLOGY_MAX_BYTES = 24 * 1024 * 1024
from vm_native import inflate_cache, CACHE_MAX_COMPRESSED, CACHE_MAX_BYTES
from vm_native_topology import decode_asset


TOPOLOGY_CACHE_REV = 'v0.7.1-preview1-framed-native-1'


def _valid_cached_graph(item):
    if not isinstance(item, dict) or not isinstance(item.get('status'), str):
        return False
    if item.get('connection_coverage') not in ('complete', 'partial', 'unavailable'):
        return False
    if not all(isinstance(item.get(k), list) for k in
               ('modules', 'cables', 'cabinets', 'buses', 'bus_endpoints', 'issues')):
        return False
    if not all(isinstance(x, str) for x in item['issues']):
        return False
    requirements = {
        'modules': ('id','type','cabinet','record','system','confidence'),
        'cables': ('record','module_a','module_b','jack_a','jack_b','endpoints_resolved'),
        'cabinets': ('id','module_instances','system'),
        'buses': ('bus','name','group'),
        'bus_endpoints': ('module_id','jack_or_control','bus'),
    }
    for field, keys in requirements.items():
        if not all(isinstance(row, dict) and all(k in row for k in keys)
                   for row in item[field]):
            return False
    if not all(isinstance(row['id'], str) and isinstance(row['type'], str) and type(row['system']) is bool
               and isinstance(row['cabinet'], str) for row in item['modules']):
        return False
    if not all(isinstance(row['module_a'], str) and isinstance(row['module_b'], str)
               and isinstance(row['endpoints_resolved'], bool) for row in item['cables']):
        return False
    counts = item.get('unresolved_uuid_counts', {})
    if not all(k in item for k in ('bytes','format_recognition','input_blake2b128')):
        return False
    evidence = item.get('unresolved_uuid_evidence', {})
    if not isinstance(evidence,dict) or not all(isinstance(v,str) for v in evidence.values()):
        return False
    if not all(isinstance(e['module_id'],str) for e in item['bus_endpoints']):
        return False
    return isinstance(counts, dict) and all(isinstance(k, str) and type(v) is int and v >= 0
                                          for k, v in counts.items())


class TopologyCache:
    """Transactional compressed structural cache, separate from ownership data.

    Relies on ScanCache's authoritative content digest (already calculated by
    the main audit). The sqlite DB avoids a 30 MB+ scan_cache.json and thousands
    of individual cache files. Local installation is resolved on each audit.
    """
    def __init__(self, out_dir: Path, scan_cache, max_bytes: int):
        self.scan_cache = scan_cache
        self.enabled = bool(scan_cache and scan_cache.enabled)
        self.max_bytes = max_bytes
        self.hits = self.misses = 0
        self.db = None
        if not self.enabled:
            return
        try:
            self.db = sqlite3.connect(out_dir / 'topology_cache.sqlite3')
            self.db.execute('CREATE TABLE IF NOT EXISTS topology_cache ('
                            'name TEXT PRIMARY KEY, digest TEXT NOT NULL, rev TEXT NOT NULL, '
                            'payload BLOB NOT NULL)')
        except (sqlite3.Error, OSError):
            self.close()
            self.enabled = False

    def _key(self, path):
        key, stamp = self.scan_cache._key_and_stamp(path)
        return key, stamp['blake2b128'] + ':' + str(self.max_bytes)

    def get(self, path):
        if not self.enabled:
            return None
        try:
            name, digest = self._key(path)
            row = self.db.execute('SELECT payload FROM topology_cache WHERE '
                                  'name=? AND digest=? AND rev=? AND length(payload)<=?',
                                  (name, digest, TOPOLOGY_CACHE_REV, CACHE_MAX_COMPRESSED)).fetchone()
            if row:
                item = json.loads(inflate_cache(row[0]))
                if _valid_cached_graph(item):
                    self.hits += 1
                    return item
        except (OSError, ValueError, TypeError, RecursionError, sqlite3.Error, zlib.error):
            pass
        self.misses += 1
        return None

    def put(self, path, item):
        if not self.enabled:
            return
        try:
            name, digest = self._key(path)
            if item.get('input_blake2b128') and digest.split(':')[0] != item['input_blake2b128']:
                return
            raw = json.dumps(item, ensure_ascii=False, allow_nan=False,
                             separators=(',', ':')).encode('utf-8')
            if len(raw) > CACHE_MAX_BYTES:
                return
            data = zlib.compress(raw, 5)
            if len(data) > CACHE_MAX_COMPRESSED:
                return
            self.db.execute('INSERT OR REPLACE INTO topology_cache(name,digest,rev,payload) '
                            'VALUES (?,?,?,?)', (name, digest, TOPOLOGY_CACHE_REV, data))
        except (OSError, ValueError, TypeError, sqlite3.Error):
            pass

    def close(self):
        if self.db is not None:
            try:
                self.db.commit()
                self.db.close()
            except sqlite3.Error:
                pass
            self.db = None

def _table_csv(path, fields, rows):
    with path.open('w', encoding='utf-8-sig', newline='') as out:
        w = csv.DictWriter(out, fieldnames=fields, extrasaction='ignore')
        w.writeheader()
        w.writerows(rows)


def _link_class(a, b) -> str:
    if not a or not b:
        return 'unresolved'
    if a['system'] and b['system']:
        return 'system-internal'
    if a['system'] or b['system']:
        return 'cabinet-to-system'
    return 'cabinet-to-cabinet' if a['cabinet'] != b['cabinet'] else 'within-cabinet'


def write_topology_reports(out_dir: Path, preset_root: Path, paths: list[Path],
                           max_bytes: int = TOPOLOGY_MAX_BYTES, scan_cache=None) -> dict:
    index, modules, cables, buses, endpoints, issues, missing_ids = [], [], [], [], [], [], []
    assets = {}
    cache = TopologyCache(out_dir, scan_cache, max_bytes)
    try:
        for n, p in enumerate(paths, 1):
            rel = p.relative_to(preset_root).as_posix()
            try:
                item = cache.get(p)
                if item is None:
                    item = decode_asset(p, max_bytes=max_bytes)
                    cache.put(p, item)
            except Exception as exc:
                # Topology remains optional. The established dependency audit
                # is never affected by a malformed or unsupported structure.
                item = {'relative_path': rel, 'status': 'decode-error', 'bytes': None,
                        'cabinets': [], 'modules': [], 'cables': [], 'buses': [],
                        'bus_endpoints': [], 'issues': [f'{type(exc).__name__}: {str(exc)[:250]}'],
                        'bus_declared_count': None, 'mode': 'saved-connections-only',
                        'format_recognition': 'unknown', 'connection_coverage': 'unavailable',
                        'unresolved_uuid_counts': {}}
            item['relative_path'] = rel
            assets[rel] = item
            id_counts = Counter(m['id'] for m in item['modules'])
            names = {m['id']: m for m in item['modules'] if id_counts[m['id']] == 1}
            classes = Counter()
            for edge in item['cables']:
                a, b = names.get(edge['module_a']), names.get(edge['module_b'])
                link = _link_class(a, b) if edge['endpoints_resolved'] else 'unresolved'
                classes[link] += 1
                crossing = bool(a and b and a['cabinet'] != b['cabinet'])
                cables.append({'relative_path': rel, **edge,
                               'cabinet_a': a['cabinet'] if a else '',
                               'cabinet_b': b['cabinet'] if b else '',
                               'cross_cabinet': crossing,
                               'link_class': link,
                               'type_a': a['type'] if a else '',
                               'type_b': b['type'] if b else ''})
            for m in item['modules']:
                modules.append({'relative_path': rel, **m})
            for b in item['buses']:
                buses.append({'relative_path': rel, **b})
            for e in item['bus_endpoints']:
                mod = names.get(e['module_id'])
                endpoints.append({'relative_path': rel, **e,
                                  'module_type': mod['type'] if mod else ''})
            for uuid, count in item.get('unresolved_uuid_counts', {}).items():
                evidence = item.get('unresolved_uuid_evidence', {}).get(uuid, 'unknown-or-opaque-reference')
                missing_ids.append({'relative_path': rel, 'module_uuid': uuid,
                                    'cable_endpoint_mentions': count, 'evidence': evidence})
            for i in item['issues']:
                issues.append({'relative_path': rel, 'status': item['status'], 'issue': i})
            index.append({'relative_path': rel, 'status': item['status'],
                'format_recognition': item.get('format_recognition', ''),
                'connection_coverage': item.get('connection_coverage', 'unavailable'),
                'file_bytes': item['bytes'], 'cabinet_count': len(item['cabinets']),
                'module_instances': len(item['modules']),
                'system_instances': sum(m['system'] for m in item['modules']),
                'direct_cables': len(item['cables']),
                'cross_cabinet_cables': sum(x.get('cross_cabinet', False) for x in cables[-len(item['cables']):]) if item['cables'] else 0,
                'cabinet_to_cabinet_cables': classes['cabinet-to-cabinet'],
                'cabinet_to_system_cables': classes['cabinet-to-system'],
                'within_cabinet_cables': classes['within-cabinet'],
                'system_internal_cables': classes['system-internal'],
                'hidden_buses': len(item['buses']),
                'bus_endpoint_assignments': len(item['bus_endpoints']),
                'unresolved_cable_endpoints': classes['unresolved'],
                'unresolved_unique_uuids': len(item.get('unresolved_uuid_counts', {})),
                'issues': len(item['issues'])})
            if n % 500 == 0:
                print(f'  topology {n}/{len(paths)}', flush=True)
    finally:
        cache.close()

    _table_csv(out_dir/'topology_summary.csv', list(index[0]) if index else ['relative_path'], index)
    _table_csv(out_dir/'topology_modules.csv', ['relative_path','id','type','cabinet','record','x','width','system','confidence'], modules)
    _table_csv(out_dir/'topology_cables.csv', ['relative_path','record','module_a','module_b','jack_a','jack_b','jack_index_a','jack_index_b','color','endpoints_resolved','unresolved_reason','direction','signal_type','confidence','cabinet_a','cabinet_b','cross_cabinet','link_class','type_a','type_b'], cables)
    _table_csv(out_dir/'topology_buses.csv', ['relative_path','bus','name','group','type','source','confidence'], buses)
    _table_csv(out_dir/'topology_bus_endpoints.csv', ['relative_path','module_id','module_type','jack_or_control','bus','bus_matched','source','confidence','matching_groups','group_resolution'], endpoints)
    _table_csv(out_dir/'topology_unresolved_endpoints.csv', ['relative_path','module_uuid','cable_endpoint_mentions','evidence'], missing_ids)
    _table_csv(out_dir/'topology_issues.csv', ['relative_path','status','issue'], issues)
    coverage = {
        'assets': len(index), 'decoded': sum(x['status']=='ok' for x in index),
        'fully_resolved_connections': sum(x['connection_coverage']=='complete' for x in index),
        'partially_resolved_connections': sum(x['connection_coverage']=='partial' for x in index),
        'skipped_large': sum(x['status']=='skipped-size-limit' for x in index),
        'direct_cables': len(cables), 'module_instances': len(modules),
        'cabinet_to_cabinet_cables': sum(x['cabinet_to_cabinet_cables'] for x in index),
        'cabinet_to_system_cables': sum(x['cabinet_to_system_cables'] for x in index),
        'hidden_buses': len(buses), 'bus_assignments': len(endpoints),
        'unresolved_cable_records': sum(x['unresolved_cable_endpoints'] for x in index),
        'unresolved_unique_uuid_mentions': len(missing_ids),
        'issues': len(issues), 'max_bytes_per_asset': max_bytes,
        'topology_cache_hits': cache.hits, 'topology_cache_misses': cache.misses,
        'statement': 'saved serialized connections only; no inferred signal flow'}
    (out_dir/'topology.json').write_text(json.dumps({
        'schema': 'voltage-topology/0.7.1-preview.1', 'coverage': coverage,
        'assets': assets}, ensure_ascii=False, separators=(',', ':')), encoding='utf-8')
    _write_dashboard(out_dir/'topology_report.html', index)
    return {'asset_count': len(index), 'decoded': coverage['decoded'],
            'fully_resolved_connections': coverage['fully_resolved_connections'],
            'partially_resolved_connections': coverage['partially_resolved_connections'],
            'skipped_large': coverage['skipped_large'],
            'module_instances': len(modules), 'direct_cables': len(cables),
            'cross_cabinet_cables': sum(x['cross_cabinet_cables'] for x in index),
            'cabinet_to_cabinet_cables': coverage['cabinet_to_cabinet_cables'],
            'cabinet_to_system_cables': coverage['cabinet_to_system_cables'],
            'hidden_buses': len(buses), 'bus_assignments': len(endpoints),
            'unresolved_cable_endpoints': coverage['unresolved_cable_records'],
            'topology_cache_hits': cache.hits, 'topology_cache_misses': cache.misses,
            'issues': len(issues)}

def _write_dashboard(path: Path, rows: list[dict]):
    # Embedded data and CSS; no external dependencies. Escaped JSON protects
    # against untrusted preset filenames becoming script/HTML injection.
    data = json.dumps(rows, ensure_ascii=False).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')
    page = '''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>VM Topology · 0.7.1 preview</title>
<style> :root{color-scheme:light dark;--bg:#fbfbfd;--fg:#181b24;--panel:#fff;--border:#d3d8e2;--muted:#606979;--accent:#3568ca}
@media(prefers-color-scheme:dark){:root{--bg:#10141c;--fg:#edf0f6;--panel:#1d2430;--border:#3b4657;--muted:#bac4d5;--accent:#91b8fa}}
html[data-theme="dark"]{color-scheme:dark;--bg:#10141c;--fg:#edf0f6;--panel:#1d2430;--border:#3b4657;--muted:#bac4d5;--accent:#91b8fa}
html[data-theme="light"]{color-scheme:light;--bg:#fbfbfd;--fg:#181b24;--panel:#fff;--border:#d3d8e2;--muted:#606979;--accent:#3568ca}
body{margin:auto;max-width:1300px;padding:24px;font:15px system-ui,Segoe UI,sans-serif;background:var(--bg);color:var(--fg)}h1{margin-bottom:3px}small,.muted{color:var(--muted)}header,section{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:18px;margin-bottom:18px}input,select{background:var(--panel);color:var(--fg);border:1px solid var(--border);border-radius:7px;padding:9px;max-width:100%}label{margin-right:12px}table{border-collapse:collapse;width:100%}th,td{padding:8px 10px;border-bottom:1px solid var(--border);text-align:left}th{position:sticky;top:0;background:var(--panel)}tr:hover{background:color-mix(in srgb,var(--accent) 10%, transparent)}.scroll{overflow:auto;max-height:65vh}a{color:var(--accent)}.ok{color:#15855c}.warn{color:#bf8618}.metrics{display:flex;flex-wrap:wrap;gap:8px;margin:15px 0}.metric{background:var(--panel);border:1px solid var(--border);padding:10px 14px;border-radius:10px;min-width:120px}.metric strong{font-size:20px;display:block}.toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center}code{font-size:12px}</style></head><body>
<header><h1>Voltage Modular · Topology inventory</h1><p class="muted">v0.7.1 Offline · Read-only structural evidence · Not a simulation of signal flow</p><div class="toolbar"><label>Theme <select id="theme"><option value="auto">Auto</option><option value="dark">Dark</option><option value="light">Light</option></select></label><label>Search <input id="search" placeholder="Preset or cabinet path"></label><label>Status <select id="status"><option value="">All</option><option value="ok">Decoded</option><option value="skipped-size-limit">Large: skipped</option><option value="other">Other</option></select></label><label>Connection coverage <select id="coverage"><option value="">All</option><option value="complete">Complete</option><option value="partial">Partial</option><option value="unavailable">Unavailable</option></select></label></div></header>
<section><h2>Saved structures</h2><div id="metrics" class="metrics"></div><p class="muted">The CSVs contain exact module IDs, cabinet memberships, jack names, direct-cable endpoints and named bus assignments. Direction, jack signal type, module-internal routing, and Java API I/O bypass paths are not inferred. Files exceeding the topology size limit are explicitly skipped.</p></section>
<section><h2>Asset inventory <small id="count"></small></h2><div class="scroll"><table><thead><tr><th>Asset</th><th>Status</th><th>Modules</th><th>Cables</th><th>Cabinet-to-cabinet</th><th>Cabinet-to-system</th><th>Coverage</th><th>Buses</th><th>Assignments</th><th>Issues</th></tr></thead><tbody id="rows"></tbody></table></div><p class="muted">Open <code>topology.json</code> for per-asset records; <code>topology_cables.csv</code> for exact saved links.</p></section>
<script id="topology-data" type="application/json">__JSON__</script><script>
(()=>{'use strict';const rows=JSON.parse(document.getElementById('topology-data').textContent),$=id=>document.getElementById(id),theme=$('theme'),saved=localStorage.getItem('vmAuditTheme')||'auto';theme.value=['auto','light','dark'].includes(saved)?saved:'auto';document.documentElement.dataset.theme=theme.value;theme.addEventListener('change',()=>{document.documentElement.dataset.theme=theme.value;localStorage.setItem('vmAuditTheme',theme.value)});
const metrics=[['Files',rows.length],['Modules',rows.reduce((s,r)=>s+r.module_instances,0)],['Direct cables',rows.reduce((s,r)=>s+r.direct_cables,0)],['Partial connections',rows.filter(r=>r.connection_coverage==='partial').length],['Cabinet-to-cabinet links',rows.reduce((s,r)=>s+r.cabinet_to_cabinet_cables,0)],['Cabinet-to-system links',rows.reduce((s,r)=>s+r.cabinet_to_system_cables,0)],['Hidden buses',rows.reduce((s,r)=>s+r.hidden_buses,0)],['Size-limited',rows.filter(r=>r.status==='skipped-size-limit').length]];
for(const [k,v] of metrics){const d=document.createElement('div');d.className='metric';const b=document.createElement('strong');b.textContent=v.toLocaleString();d.append(b,document.createTextNode(k));$('metrics').append(d)}
function render(){const q=$('search').value.trim().toLowerCase(),status=$('status').value,coverage=$('coverage').value,subset=rows.filter(r=>r.relative_path.toLowerCase().includes(q)&&(status===''||(status==='other'?!['ok','skipped-size-limit'].includes(r.status):r.status===status))&&(!coverage||r.connection_coverage===coverage));$('count').textContent='('+subset.length+' shown)';const frag=document.createDocumentFragment();for(const r of subset.slice(0,4000)){const tr=document.createElement('tr');for(const val of [r.relative_path,r.status,r.module_instances,r.direct_cables,r.cabinet_to_cabinet_cables,r.cabinet_to_system_cables,r.connection_coverage,r.hidden_buses,r.bus_endpoint_assignments,r.issues]){const td=document.createElement('td');td.textContent=String(val);tr.append(td)}frag.append(tr)}$('rows').textContent='';$('rows').appendChild(frag)}$('search').addEventListener('input',render);$('status').addEventListener('change',render);$('coverage').addEventListener('change',render);render();})();
</script></body></html>'''
    path.write_text(page.replace('__JSON__', data), encoding='utf-8')
