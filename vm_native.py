"""Bounded, read-only native tree framing; never execute private module state.

The envelope is witnessed in native Voltage Modular presets and cabinets.
Unknown variant payloads remain length-delimited evidence, not Python objects.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import math
from pathlib import Path
import re
import struct
import zlib

NATIVE_REV = 'native-tree-preview1'
DEFAULT_MAX_BYTES = 24 * 1024 * 1024
CACHE_MAX_BYTES = 64 * 1024 * 1024
CACHE_MAX_COMPRESSED = 32 * 1024 * 1024


class NativeError(ValueError):
    def __init__(self, status: str, message: str, offset: int | None = None):
        self.status = status
        self.offset = offset
        super().__init__(message + (f' at byte {offset}' if offset is not None else ''))


@dataclass(frozen=True)
class Blob:
    start: int
    size: int
    sha256: str

    def record(self):
        return {'payload_offset': self.start, 'bytes': self.size, 'sha256': self.sha256}


@dataclass(frozen=True)
class Property:
    name: str
    tag: int
    kind: str
    value: object
    start: int
    end: int
    encoded_sha256: str
    decoded: bool = True
    raw_hex: str = ''

    def record(self):
        return {'name': self.name, 'type_tag': self.tag, 'type': self.kind,
                'value': self.value.record() if isinstance(self.value, Blob) else self.value,
                'offset': self.start, 'end': self.end,
                'encoded_sha256': self.encoded_sha256, 'decoded': self.decoded,
                'raw_hex': self.raw_hex}


@dataclass(frozen=True)
class Node:
    name: str
    properties: tuple[Property, ...]
    children: tuple[Node, ...]
    start: int
    end: int

    def prop(self, name: str):
        return next((p for p in self.properties if p.name == name), None)

    def value(self, name: str, default=None):
        p = self.prop(name)
        return p.value if p is not None and p.decoded else default

    def child(self, name: str):
        matches = [n for n in self.children if n.name == name]
        if len(matches) > 1:
            raise NativeError('malformed', f'Duplicate host section {name!r}', self.start)
        return matches[0] if matches else None


@dataclass
class Budget:
    nodes: int = 0
    properties: int = 0
    max_nodes: int = 100000
    max_properties: int = 500000
    max_depth: int = 64
    max_string_bytes: int = 1024 * 1024
    issues: list[str] = field(default_factory=list)


class Reader:
    def __init__(self, data, *, base_offset=0, budget=None):
        self.data = memoryview(data)
        self.pos = 0
        self.base = base_offset
        self.budget = budget if budget is not None else Budget()

    def fail(self, message, status='malformed'):
        raise NativeError(status, message, self.base + self.pos)

    def take(self, length):
        if length < 0 or length > len(self.data) - self.pos:
            self.fail('Declared field exceeds available bytes')
        start = self.pos
        self.pos += length
        return self.data[start:self.pos]

    def count(self):
        width = self.take(1)[0]
        if width > 4:
            self.fail('Invalid or negative count/length prefix')
        return int.from_bytes(self.take(width), 'little')

    def name(self):
        start = self.pos
        # Names are small identifiers; text values have their own explicit size.
        stop = min(len(self.data), start + 4096)
        while self.pos < stop and self.data[self.pos] != 0:
            self.pos += 1
        if self.pos == stop:
            self.fail('Unterminated or oversized node/property name')
        raw = self.data[start:self.pos].tobytes()
        self.pos += 1
        try:
            name = raw.decode('utf-8', 'strict')
        except UnicodeError:
            self.fail('Invalid UTF-8 name')
        if not name:
            self.fail('Empty node/property name')
        return name

    def property(self):
        start = self.base + self.pos
        name = self.name()
        size = self.count()
        value_offset = self.base + self.pos
        encoded = self.take(size)
        tag = encoded[0] if size else 0
        payload = encoded[1:] if size else encoded
        kinds = {0:'void', 1:'int32', 2:'bool', 3:'bool', 4:'float64',
                 5:'utf8', 6:'int64', 8:'binary', 9:'undefined'}
        kind = kinds.get(tag, f'unknown-tag-{tag}')
        decoded = True
        raw_hex = ''
        if tag in (0, 9):
            if (tag == 0 and size != 0) or (tag == 9 and size != 1):
                self.fail('Invalid empty value size')
            value = None
        elif tag in (2, 3):
            if size != 1:
                self.fail('Invalid boolean size')
            value = tag == 2
        elif tag in (1, 6):
            if len(payload) != (4 if tag == 1 else 8):
                self.fail('Invalid integer size')
            value = int.from_bytes(payload, 'little', signed=True)
        elif tag == 4:
            if len(payload) != 8:
                self.fail('Invalid floating-point size')
            value = struct.unpack('<d', payload)[0]
            raw_hex = payload.hex()
            if not math.isfinite(value):
                value, decoded = None, False
                self.budget.issues.append(f'Non-finite scalar at byte {start}')
        elif tag == 5 and len(payload) <= self.budget.max_string_bytes:
            if not payload or payload[-1] != 0:
                self.fail('Unterminated string value')
            try:
                value = payload[:-1].tobytes().decode('utf-8', 'strict')
            except UnicodeError:
                self.fail('Invalid UTF-8 value')
        else:
            value = Blob(value_offset + 1, len(payload), hashlib.sha256(payload).hexdigest())
            if tag != 8:
                decoded = False
                self.budget.issues.append(f'Undecoded {kind} payload at byte {start}')
        return Property(name, tag, kind, value, start, self.base + self.pos,
                        hashlib.sha256(encoded).hexdigest(), decoded, raw_hex)

    def tree(self, depth=0):
        if depth > self.budget.max_depth or self.budget.nodes >= self.budget.max_nodes:
            self.fail('Tree depth/node budget exceeded', 'resource-limit')
        self.budget.nodes += 1
        start = self.base + self.pos
        name = self.name()
        count = self.count()
        if count > self.budget.max_properties - self.budget.properties:
            self.fail('Property budget exceeded', 'resource-limit')
        # Every property requires at least a name terminator and a length prefix.
        if count > (len(self.data) - self.pos) // 3:
            self.fail('Impossible property count')
        self.budget.properties += count
        props = tuple(self.property() for _ in range(count))
        if len({p.name for p in props}) != len(props):
            self.fail('Duplicate property name')
        child_count = self.count()
        if child_count > self.budget.max_nodes - self.budget.nodes:
            self.fail('Child node budget exceeded', 'resource-limit')
        if child_count > (len(self.data) - self.pos) // 4:
            self.fail('Impossible child count')
        children = tuple(self.tree(depth + 1) for _ in range(child_count))
        return Node(name, props, children, start, self.base + self.pos)

    def read(self):
        tree = self.tree()
        if self.pos != len(self.data):
            self.fail('Trailing bytes after root tree')
        return tree


@dataclass
class Asset:
    raw: bytes
    root: Node
    format: str
    kind: str
    budget: Budget
    wrapper: Node | None = None


def read_asset(path: Path, *, max_bytes=DEFAULT_MAX_BYTES) -> Asset:
    path = Path(path)
    try:
        if path.stat().st_size > max_bytes:
            raise NativeError('skipped-size-limit', 'File exceeds native read limit')
        with path.open('rb') as stream:
            raw = stream.read(max_bytes + 1)
    except OSError as exc:
        raise NativeError('read-error', str(exc)) from exc
    if len(raw) > max_bytes:
        raise NativeError('skipped-size-limit', 'File exceeds native read limit')
    if not raw.startswith((b'main\0', b'localProduct\0', b'SavedCabinet\0', b'cabinet_')):
        raise NativeError('unsupported-layout', 'No witnessed native tree root')
    budget = Budget()
    root = Reader(raw, budget=budget).read()
    if root.name == 'main':
        version = root.prop('preset_File_Version')
        if version is None or version.kind != 'int32' or version.value != 1:
            raise NativeError('unsupported-version', 'Unverified native preset version')
        return Asset(raw, root, 'full-preset-main', 'preset', budget)
    if path.suffix.lower() != '.cabinet':
        raise NativeError('unsupported-layout', 'Cabinet envelope needs .cabinet context')
    if root.name == 'localProduct':
        data = root.prop('data')
        if root.value('productType') != 'cabinets' or data is None or data.tag != 8:
            raise NativeError('unsupported-layout', 'Unverified localProduct payload')
        blob = data.value
        nested = Reader(memoryview(raw)[blob.start:blob.start+blob.size],
                        base_offset=blob.start, budget=budget).read()
        if nested.name != 'SavedCabinet':
            raise NativeError('unsupported-layout', 'Unexpected Cabinet data root')
        return Asset(raw, nested, 'native-localProduct-SavedCabinet', 'cabinet', budget, root)
    if root.name == 'SavedCabinet' or re.fullmatch(r'cabinet_\d+', root.name):
        return Asset(raw, root, 'native-cabinet-candidate', 'cabinet', budget)
    raise NativeError('unsupported-layout', 'Unverified root layout')


def cabinets(asset: Asset):
    if asset.kind == 'preset':
        parent = asset.root.child('cabinets')
        return [(n.name, n) for n in parent.children if re.fullmatch(r'cabinet_\d+', n.name)] if parent else []
    if asset.root.name == 'SavedCabinet':
        node = asset.root.child('cabinet')
        return [('cabinet_saved', node)] if node else []
    return [(asset.root.name, asset.root)]


def modules(asset: Asset):
    for cabinet_id, cabinet in cabinets(asset):
        for node in cabinet.children:
            if re.fullmatch(r'module_\d+', node.name):
                yield cabinet_id, node


def inflate_cache(payload, max_bytes=CACHE_MAX_BYTES):
    if len(payload) > CACHE_MAX_COMPRESSED:
        raise ValueError('Compressed cache limit exceeded')
    obj = zlib.decompressobj()
    result = obj.decompress(payload, max_bytes + 1)
    if len(result) > max_bytes or not obj.eof or obj.unconsumed_tail or obj.unused_data:
        raise ValueError('Invalid or oversized cache payload')
    return result
