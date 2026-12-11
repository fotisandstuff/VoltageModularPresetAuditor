"""Lossless storage maintenance for completed reports; never opens preset files."""
from __future__ import annotations
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import tempfile
import zipfile

COMPACT_FILES = ('state.json','state_controls.csv','state_modules.csv',
                 'state_mappings.csv','state_perform.csv','state_opaque.csv')
from vm_state import ALL_OUTPUTS as STATE_REPORTS

REPORT_FILES = {
    'cabinet_dependencies.csv', 'cabinet_report.html', 'cabinet_summary.csv', 'diagnostics.txt',
    'functional_exceptions.csv', 'missing_cabinet_modules.csv', 'missing_modules.csv', 'modpreset_targets.csv',
    'parse_issues.csv', 'preset_dependencies.csv', 'preset_types.csv', 'behavior_probe.csv', 'report.html',
    'report.json', 'scan_timing.csv', 'relocation_manifest.csv', 'report_storage.json', 'topology.json',
    'topology_report.html', 'topology_summary.csv', 'topology_modules.csv', 'topology_cables.csv', 'topology_buses.csv',
    'topology_bus_endpoints.csv', 'topology_unresolved_endpoints.csv', 'topology_issues.csv', *STATE_REPORTS,
}


def _stamp(path):
    s=path.stat()
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)


def _verify_gzip(path,expected_size,expected_sha):
    digest=hashlib.sha256();size=0
    with gzip.open(path,'rb') as stream:
        while block:=stream.read(1024*1024):
            size+=len(block)
            if size>expected_size:raise ValueError('Compressed report exceeds original size')
            digest.update(block)
    if size!=expected_size or digest.hexdigest()!=expected_sha:
        raise ValueError('Compressed report failed byte-for-byte verification')


def _audit_marker(folder):
    marker=folder/'report.json'
    if marker.is_symlink() or not marker.is_file() or marker.stat().st_size>64*1024*1024:
        raise ValueError('Choose a completed offline audit folder containing report.json')
    with marker.open(encoding='utf-8') as f:report=json.load(f)
    if not isinstance(report,dict) or report.get('tool')!='Voltage Modular Preset Dependency Auditor':
        raise ValueError('Unrecognized audit report; nothing changed')
    if report.get("edition") != "offline":
        raise ValueError("Choose a report created by the offline edition")
    return report


def compact_audit(folder):
    folder=Path(folder).resolve();report=_audit_marker(folder)
    if (folder/'report_storage.json').is_symlink():
        raise ValueError('Refusing a symbolic storage manifest')
    if not str(report.get('version','')).startswith('0.7.1'):
        raise ValueError('This compactor supports 0.7.1 state reports; nothing changed')
    sources=[folder/name for name in COMPACT_FILES if (folder/name).exists()]
    if not sources:return {'changed':[], 'bytes_saved':0}
    changes=[];stamps={}
    with tempfile.TemporaryDirectory(prefix='.vm-compact-',dir=folder) as td:
        stage=Path(td)
        for source in sources:
            if source.is_symlink() or (folder/(source.name+'.gz')).is_symlink():
                raise ValueError('Refusing a symbolic link in report outputs')
            stamp=_stamp(source);stamps[source]=stamp
            target=stage/(source.name+'.gz');digest=hashlib.sha256();size=0
            with source.open('rb') as src,target.open('wb') as raw:
                with gzip.GzipFile(fileobj=raw,mode='wb',filename='',compresslevel=6,mtime=0) as gz:
                    while block:=src.read(1024*1024):
                        size+=len(block);digest.update(block);gz.write(block)
            if _stamp(source)!=stamp or size!=stamp[2]:
                raise ValueError('An audit file changed during compression; originals retained')
            _verify_gzip(target,size,digest.hexdigest())
            changes.append({'original':source.name,'compressed':target.name,'original_bytes':size,
                            'compressed_bytes':target.stat().st_size,'uncompressed_sha256':digest.hexdigest()})
        # Prepare and verify every replacement before publishing or deleting originals.
        if any(_stamp(p)!=stamps[p] for p in sources):
            raise ValueError('An audit file changed; originals retained')
        for item in changes:(stage/item['compressed']).replace(folder/item['compressed'])
        for source in sources:
            if _stamp(source)!=stamps[source]:
                raise ValueError('An audit file changed before cleanup; changed original retained')
            source.unlink()
    page=folder/'state_report.html'
    if page.is_file() and not page.is_symlink() and page.stat().st_size<=32*1024*1024:
        text=page.read_text(encoding='utf-8')
        old="$('detail').textContent='Detail preview omitted to keep this large report responsive. Complete records are in state.json and the state CSV exports.'"
        new="$('detail').textContent='Detail preview omitted to keep this large report responsive. Complete records are in state.json.gz; extract compressed JSON/CSV files with 7-Zip.'"
        if text.count(old)==1:page.write_text(text.replace(old,new),encoding='utf-8')
    result={'operation':'lossless-report-compression','auditor_version_unchanged':report['version'],
            'changed':changes,'bytes_saved':sum(x['original_bytes']-x['compressed_bytes'] for x in changes),
            'note':'Every compressed file was decompressed and SHA-256 verified before removing its original. '
                   'Extract .gz files with 7-Zip when plain JSON/CSV is needed.'}
    target=folder/'report_storage.json'
    if target.is_symlink():raise ValueError('Refusing a symbolic storage manifest')
    target.write_text(json.dumps(result,indent=2),encoding='utf-8')
    return result


def share_audit(folder,out=None):
    """Archive report outputs only; caches stay on disk for warm audits."""
    folder=Path(folder).resolve();_audit_marker(folder)
    out=Path(out).absolute() if out else folder.parent/(folder.name+'-share.zip')
    if out.suffix.lower()!='.zip' or out.is_symlink():
        raise ValueError('Share output must be a regular .zip path')
    reports=[]
    for p in sorted(folder.iterdir()):
        if not p.is_file() or p.is_symlink() or 'cache' in p.name.lower():continue
        if p.name in REPORT_FILES:
            reports.append(p)
    out.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.vm-share-',dir=out.parent) as td:
        temporary=Path(td)/'audit.zip'
        with zipfile.ZipFile(temporary,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
            for p in reports:
                z.write(p,'_VM_Audit_Offline/'+p.name,compress_type=zipfile.ZIP_STORED if p.suffix=='.gz' else zipfile.ZIP_DEFLATED)
        with zipfile.ZipFile(temporary) as z:
            if z.testzip() is not None:raise ValueError('Share archive verification failed')
        temporary.replace(out)
    return out


def main():
    parser=argparse.ArgumentParser(description='Compact completed 0.7.1 audits without scanning any presets')
    parser.add_argument('audit_folder',type=Path)
    parser.add_argument('--share',action='store_true',help='Also create a report ZIP without caches')
    parser.add_argument('--share-only',action='store_true',help='Create a report ZIP without changing report files')
    args=parser.parse_args()
    try:
        if not args.share_only:
            result=compact_audit(args.audit_folder)
            print(f"Compacted {len(result['changed'])} files; saved {result['bytes_saved']/1024**2:.1f} MiB.")
        if args.share or args.share_only:print('Share ZIP:',share_audit(args.audit_folder))
        print('Caches retained. No preset files were read or changed.')
    except (OSError,ValueError,RecursionError,zipfile.BadZipFile) as exc:
        print('Storage operation failed:',exc)
        return 1
    return 0


if __name__=='__main__':raise SystemExit(main())
