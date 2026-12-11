"""Voltage Modular Preset Auditor. Inspect local presets, cabinets and module presets offline."""

from __future__ import annotations

import argparse
import csv
import hashlib
import mmap
import html
import io
import json
import os
import re
import shutil
import stat
import sys
import time
import zipfile
import zlib

from collections import Counter, defaultdict
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Optional


from vm_topology import write_topology_reports
from vm_report_storage import REPORT_FILES
from vm_state import (write_state_reports, OUTPUTS as STATE_OUTPUTS,
                      ALL_OUTPUTS as ALL_STATE_OUTPUTS, DETAIL_OUTPUTS as STATE_DETAIL_OUTPUTS)

VERSION = "0.7.1"


# v0.6.2.2: self-contained report UI. These styles/scripts are embedded into
# generated HTML so reports remain portable when copied away from the audit folder.
REPORT_UI_CSS = r'''
/* Voltage Modular Auditor UI polish */
:root {
  color-scheme: light;
  --vm-bg: #f5f7fb;
  --vm-surface: #ffffff;
  --vm-surface-2: #f8fafc;
  --vm-text: #172033;
  --vm-muted: #64748b;
  --vm-border: #d8e0ea;
  --vm-border-strong: #c2ccd9;
  --vm-accent: #6b46c1;
  --vm-accent-soft: #eee9fb;
  --vm-accent-text: #4c2a92;
  --vm-code-bg: #eef2f7;
  --vm-row-hover: #f7f4ff;
  --vm-ok: #177245;
  --vm-bad: #b42318;
  --vm-shadow: 0 1px 2px rgba(15, 23, 42, .05), 0 8px 24px rgba(15, 23, 42, .04);
}
html[data-theme="dark"] {
  color-scheme: dark;
  --vm-bg: #0e1117;
  --vm-surface: #151a23;
  --vm-surface-2: #1b2230;
  --vm-text: #e7edf7;
  --vm-muted: #9ca9bc;
  --vm-border: #2a3444;
  --vm-border-strong: #3a4659;
  --vm-accent: #b69cff;
  --vm-accent-soft: #29213e;
  --vm-accent-text: #d7c9ff;
  --vm-code-bg: #202838;
  --vm-row-hover: #1d2635;
  --vm-ok: #62d49a;
  --vm-bad: #ff8f87;
  --vm-shadow: 0 1px 2px rgba(0, 0, 0, .25), 0 10px 28px rgba(0, 0, 0, .16);
}
@media (prefers-color-scheme: dark) {
  html[data-theme="auto"] {
    color-scheme: dark;
    --vm-bg: #0e1117;
    --vm-surface: #151a23;
    --vm-surface-2: #1b2230;
    --vm-text: #e7edf7;
    --vm-muted: #9ca9bc;
    --vm-border: #2a3444;
    --vm-border-strong: #3a4659;
    --vm-accent: #b69cff;
    --vm-accent-soft: #29213e;
    --vm-accent-text: #d7c9ff;
    --vm-code-bg: #202838;
    --vm-row-hover: #1d2635;
    --vm-ok: #62d49a;
    --vm-bad: #ff8f87;
    --vm-shadow: 0 1px 2px rgba(0, 0, 0, .25), 0 10px 28px rgba(0, 0, 0, .16);
  }
}
html { scroll-behavior: smooth; }
body {
  background: var(--vm-bg) !important;
  color: var(--vm-text) !important;
  margin: 0 !important;
  padding: 28px clamp(18px, 3vw, 46px) 64px !important;
  line-height: 1.48 !important;
}
body.vm-audit-ui { max-width: 1800px; margin: 0 auto !important; }
h1 { margin: 0 0 10px; letter-spacing: -.025em; font-size: clamp(1.7rem, 2.4vw, 2.35rem); }
h2 { margin: 0; font-size: 1.18rem; letter-spacing: -.01em; }
h3 { margin-top: 1.4rem; }
a { color: var(--vm-accent); }
small, .status-note { color: var(--vm-muted) !important; }
.ok { color: var(--vm-ok) !important; }
.bad { color: var(--vm-bad) !important; }
code {
  background: var(--vm-code-bg);
  color: var(--vm-text);
  border-radius: 5px;
  padding: .08em .32em;
  overflow-wrap: anywhere;
}

.vm-hero {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 20px;
  margin-bottom: 14px;
}
.vm-hero-main { min-width: 0; }
.vm-toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  flex: 0 0 auto;
}
.vm-theme-toggle, .vm-mini-button {
  appearance: none;
  border: 1px solid var(--vm-border-strong);
  background: var(--vm-surface);
  color: var(--vm-text);
  border-radius: 9px;
  padding: 7px 10px;
  font: inherit;
  font-size: .88rem;
  cursor: pointer;
  box-shadow: 0 1px 1px rgba(0,0,0,.03);
}
.vm-theme-toggle:hover, .vm-mini-button:hover { border-color: var(--vm-accent); }
.vm-theme-toggle:focus-visible, .vm-mini-button:focus-visible, .vm-section-nav a:focus-visible {
  outline: 2px solid var(--vm-accent);
  outline-offset: 2px;
}
.vm-theme-dot { display: inline-block; width: .72em; text-align: center; margin-right: 5px; }

.vm-section-nav {
  display: flex;
  flex-wrap: wrap;
  gap: 7px;
  margin: 18px 0 22px;
  padding: 10px;
  background: var(--vm-surface);
  border: 1px solid var(--vm-border);
  border-radius: 12px;
  box-shadow: var(--vm-shadow);
}
.vm-section-nav a {
  color: var(--vm-muted);
  text-decoration: none;
  border: 1px solid transparent;
  border-radius: 8px;
  padding: 6px 9px;
  font-size: .86rem;
  white-space: nowrap;
}
.vm-section-nav a:hover { color: var(--vm-accent-text); background: var(--vm-accent-soft); }

.vm-panel {
  background: var(--vm-surface);
  border: 1px solid var(--vm-border);
  border-radius: 14px;
  padding: clamp(16px, 2vw, 24px);
  margin: 0 0 18px;
  box-shadow: var(--vm-shadow);
  scroll-margin-top: 14px;
}
.vm-panel > h2:first-child {
  padding-bottom: 12px;
  margin-bottom: 12px;
  border-bottom: 1px solid var(--vm-border);
}
.vm-section-actions {
  display: flex;
  gap: 7px;
  margin: -2px 0 12px;
  flex-wrap: wrap;
}
.vm-count-badge {
  display: inline-block;
  vertical-align: middle;
  margin-left: 7px;
  padding: 2px 7px;
  border-radius: 999px;
  background: var(--vm-accent-soft);
  color: var(--vm-accent-text);
  font-size: .72rem;
  font-weight: 650;
}

/* Keep the dependency table's layout and behavior, only theme its surfaces. */
table { background: var(--vm-surface); }
th, td { border-color: var(--vm-border) !important; }
th {
  background: var(--vm-surface-2) !important;
  color: var(--vm-text);
  z-index: 2;
}
th.sortable:hover { background: var(--vm-accent-soft) !important; }
th.sortable::after { color: var(--vm-muted) !important; }
th.sortable.sort-asc::after, th.sortable.sort-desc::after { color: var(--vm-accent-text) !important; }
tbody tr:hover td { background: var(--vm-row-hover); }
.vm-panel table { margin-top: 8px; }

.vm-details-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 9px 12px;
  align-items: start;
}
.vm-details-grid > details {
  margin: 0 !important;
  border: 1px solid var(--vm-border);
  background: var(--vm-surface-2);
  border-radius: 10px;
  overflow: hidden;
  break-inside: avoid;
}
.vm-details-grid > details[open] { grid-column: auto; border-color: var(--vm-border-strong); }
.vm-details-grid > details > summary {
  cursor: pointer;
  padding: 10px 12px;
  font-weight: 540;
  overflow-wrap: anywhere;
}
.vm-details-grid > details > summary:hover { background: var(--vm-accent-soft); }
.vm-details-grid > details > :not(summary) { margin-left: 12px; margin-right: 12px; }
.vm-details-grid > details > ul { padding-left: 1.2rem; padding-bottom: 8px; }

.vm-columns-list {
  column-count: 2;
  column-gap: 28px;
}
.vm-columns-list > li {
  break-inside: avoid;
  margin: 0 0 8px;
  padding-right: 8px;
}
.vm-asset-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 6px 24px;
  padding-left: 1.25rem;
}
.vm-asset-grid > li { min-width: 0; overflow-wrap: anywhere; }

.vm-fold {
  border: 1px solid var(--vm-border);
  border-radius: 10px;
  background: var(--vm-surface-2);
  overflow: hidden;
}
.vm-fold > summary {
  cursor: pointer;
  padding: 11px 13px;
  font-weight: 650;
  color: var(--vm-accent-text);
}
.vm-fold > summary:hover { background: var(--vm-accent-soft); }
.vm-fold[open] > summary { border-bottom: 1px solid var(--vm-border); }
.vm-fold > ul { margin: 14px 16px 16px 30px; }

@media (max-width: 900px) {
  body { padding-inline: 14px !important; }
  .vm-hero { display: block; }
  .vm-toolbar { margin-top: 12px; }
  .vm-details-grid, .vm-asset-grid { grid-template-columns: 1fr; }
  .vm-columns-list { column-count: 1; }
  .vm-panel { padding: 14px; }
  .vm-section-nav { overflow-x: auto; flex-wrap: nowrap; }
  table { font-size: .9rem; }
}
'''

REPORT_UI_JS = r'''
(function(){
  const THEME_KEY = 'vm-auditor-theme';
  const THEMES = ['auto', 'dark', 'light'];
  const LABELS = {
    auto: ['◐', 'Auto'],
    dark: ['☾', 'Dark'],
    light: ['☀', 'Light']
  };
  const root = document.documentElement;
  function readStoredTheme() {
    try { return localStorage.getItem(THEME_KEY); } catch (_) { return null; }
  }
  function storeTheme(value) {
    try { localStorage.setItem(THEME_KEY, value); } catch (_) {}
  }
  let theme = readStoredTheme();
  if (!THEMES.includes(theme)) theme = 'auto';
  root.dataset.theme = theme;
  document.body.classList.add('vm-audit-ui');

  function slugify(text) {
    return (text || 'section')
      .toLowerCase()
      .replace(/\([^)]*\)/g, '')
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '') || 'section';
  }

  // Group each top-level H2 and its content into a visual panel.
  const headings = Array.from(document.querySelectorAll('body > h2'));
  const panels = [];
  headings.forEach((h2, idx) => {
    if (h2.parentElement !== document.body) return;
    const panel = document.createElement('section');
    panel.className = 'vm-panel';
    let base = slugify(h2.textContent);
    let id = base;
    let n = 2;
    while (document.getElementById(id)) id = base + '-' + n++;
    panel.id = id;
    document.body.insertBefore(panel, h2);
    let node = h2;
    while (node) {
      const next = node.nextSibling;
      if (node !== h2 && node.nodeType === 1 && node.tagName === 'H2') break;
      panel.appendChild(node);
      node = next;
    }
    panels.push(panel);
  });

  // Build two-column detail-card areas without touching their content.
  panels.forEach(panel => {
    const directDetails = Array.from(panel.children).filter(el => el.tagName === 'DETAILS');
    if (directDetails.length) {
      const grid = document.createElement('div');
      grid.className = 'vm-details-grid';
      panel.insertBefore(grid, directDetails[0]);
      directDetails.forEach(d => grid.appendChild(d));

      const actions = document.createElement('div');
      actions.className = 'vm-section-actions';
      const expand = document.createElement('button');
      expand.type = 'button';
      expand.className = 'vm-mini-button';
      expand.textContent = 'Expand all';
      expand.addEventListener('click', () => directDetails.forEach(d => d.open = true));
      const collapse = document.createElement('button');
      collapse.type = 'button';
      collapse.className = 'vm-mini-button';
      collapse.textContent = 'Collapse all';
      collapse.addEventListener('click', () => directDetails.forEach(d => d.open = false));
      actions.append(expand, collapse);
      const h2 = panel.querySelector(':scope > h2');
      if (h2) h2.insertAdjacentElement('afterend', actions);

      const badge = document.createElement('span');
      badge.className = 'vm-count-badge';
      badge.textContent = directDetails.length.toLocaleString();
      h2 && h2.appendChild(badge);
    }

    // Collapse giant "complete" inventories by default and use a two-column grid when opened.
    const title = (panel.querySelector(':scope > h2')?.textContent || '').toLowerCase();
    const directLists = Array.from(panel.children).filter(el => el.tagName === 'UL');
    directLists.forEach(ul => {
      const count = ul.children.length;
      if (/appear complete|complete cabinets|complete presets/.test(title) && count) {
        ul.classList.add('vm-asset-grid');
        const fold = document.createElement('details');
        fold.className = 'vm-fold';
        const summary = document.createElement('summary');
        summary.textContent = 'Show complete inventory (' + count.toLocaleString() + ' items)';
        panel.insertBefore(fold, ul);
        fold.append(summary, ul);
        const h2 = panel.querySelector(':scope > h2');
        if (h2) {
          const badge = document.createElement('span');
          badge.className = 'vm-count-badge';
          badge.textContent = count.toLocaleString();
          h2.appendChild(badge);
        }
      } else if (count >= 16) {
        ul.classList.add('vm-asset-grid');
      }
    });
  });

  // Turn the title into a compact hero with the theme control to the right.
  const h1 = document.querySelector('body > h1');
  if (h1) {
    const hero = document.createElement('div');
    hero.className = 'vm-hero';
    const main = document.createElement('div');
    main.className = 'vm-hero-main';
    document.body.insertBefore(hero, h1);
    hero.appendChild(main);
    main.appendChild(h1);

    // Keep the introductory scan summary with the title when it immediately follows.
    const intro = hero.nextElementSibling;
    if (intro && intro.tagName === 'P') main.appendChild(intro);

    const toolbar = document.createElement('div');
    toolbar.className = 'vm-toolbar';
    const themeBtn = document.createElement('button');
    themeBtn.type = 'button';
    themeBtn.className = 'vm-theme-toggle';
    themeBtn.title = 'Switch report theme';
    function renderTheme() {
      root.dataset.theme = theme;
      const [icon, label] = LABELS[theme];
      themeBtn.innerHTML = '<span class="vm-theme-dot">' + icon + '</span>Theme: ' + label;
    }
    themeBtn.addEventListener('click', () => {
      theme = THEMES[(THEMES.indexOf(theme) + 1) % THEMES.length];
      storeTheme(theme);
      renderTheme();
    });
    renderTheme();
    toolbar.appendChild(themeBtn);
    hero.appendChild(toolbar);
  }

  // Quick section navigation. This is intentionally navigation, not hidden tabs,
  // so browser find/search and copy/paste still work across the whole report.
  if (panels.length) {
    const nav = document.createElement('nav');
    nav.className = 'vm-section-nav';
    nav.setAttribute('aria-label', 'Report sections');
    panels.forEach(panel => {
      const h2 = panel.querySelector(':scope > h2');
      if (!h2) return;
      const a = document.createElement('a');
      a.href = '#' + panel.id;
      a.textContent = h2.childNodes[0]?.textContent?.trim() || h2.textContent.trim();
      nav.appendChild(a);
    });
    const hero = document.querySelector('.vm-hero');
    if (hero) hero.insertAdjacentElement('afterend', nav);
    else document.body.insertBefore(nav, document.body.firstChild);
  }
})();
'''

# Package-like identifiers. Voltage Module Designer requires package names
# made of lowercase letters/numbers/periods/underscores, so this is purposely
# stricter than a generic Java class-name regex.
PACKAGE_RE = re.compile(
    rb"(?<![A-Za-z0-9_])"
    rb"([a-z][a-z0-9_]{1,63}(?:\.[a-z][a-z0-9_]{1,63}){2,})"
    rb"(?![A-Za-z0-9_])"
)


# Voltage presets store module identities as Java-style slash paths, e.g.
#   com/cherryaudio/additiveoscillator/AdditiveOscillator
#   com/s_fxr_w/r_microclk/R_MicroClk
# Some older modules use a shorter package-like path such as
#   com/cherryaudio/drumOscillator
CLASS_PATH_RE = re.compile(
    rb"(?<![A-Za-z0-9_$])"
    rb"((?:[A-Za-z_][A-Za-z0-9_$]*\/){2,}[A-Za-z_][A-Za-z0-9_$]*)"
    rb"(?![A-Za-z0-9_$\/])"
)

RUNTIME_SLASH_PREFIXES = (
    "voltage/system/",
    "java/", "javax/", "jdk/", "sun/",
    "org/w3c/", "org/xml/", "org/json/", "org/apache/",
    "com/sun/", "com/fasterxml/", "com/google/",
)

# Common Java/runtime/library namespaces that are not Voltage modules.
IGNORE_PREFIXES = (
    "java.", "javax.", "jdk.", "sun.", "com.sun.",
    "org.w3c.", "org.xml.", "org.json.", "org.apache.",
    "com.fasterxml.", "com.google.", "org.slf4j.",
    "org.jetbrains.", "kotlin.", "groovy.",
)

# Voltage host/runtime packages that can occur in serialized data without
# representing a patch module dependency.
HOST_HINTS = (
    ".voltage.", ".voltagecore.", ".voltagemodular.",
)

TEXT_EXTENSIONS = {
    ".json", ".xml", ".txt", ".properties", ".mf", ".cfg", ".ini"
}


@dataclass
class Dependency:
    module_type: str
    package_id: str
    display_hint: str
    installed: bool
    confidence: str


@dataclass
class BehaviorAnalysis:
    preset_type: str = "Ambiguous"
    confidence: str = "low"
    playable: bool = False
    self_running: bool = False
    host_note_input: bool = False
    host_trigger_input: bool = False
    host_audio_input: bool = False
    host_transport_sync: bool = False
    main_audio_output: bool = False
    normalized_playable_hint: bool = False
    note_input_score: int = 0
    autonomous_score: int = 0
    audio_input_score: int = 0
    main_output_score: int = 0
    input_type: str = "None detected"
    evidence: str = ""
    autonomous_modules: str = ""
    voice_modules: str = ""



@dataclass
class ModPresetTarget:
    target_module_type: str = ""
    package_id: str = ""
    module_name: str = ""
    installed: bool = False
    resolution_method: str = "unresolved"
    confidence: str = "low"
    evidence: str = ""
    matched_voltagepreset: str = ""

def eprint(*args, **kwargs):
    print(*args, file=sys.stderr, **kwargs)


def is_preset_metadata_artifact(path: Path, root: Path) -> bool:
    """Return True for macOS AppleDouble/resource-fork pseudo-presets."""
    try:
        parts = path.relative_to(root).parts
    except Exception:
        parts = path.parts
    return path.name.startswith("._") or any(part == "__MACOSX" for part in parts)


def default_voltage_root() -> Path:
    if os.name == "nt":
        appdata = os.environ.get("APPDATA")
        if appdata:
            return Path(appdata) / "Voltage"
    # macOS fallback
    return Path.home() / "Library" / "Application Support" / "Voltage"


def printable_strings(data: bytes, min_len: int = 4) -> list[str]:
    """
    Extract both ASCII-ish and UTF-16LE-ish printable strings from arbitrary
    binary data. This is useful for Java serialization and other binary formats.
    """
    out = []

    # ASCII / UTF-8-ish printable runs.
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        try:
            out.append(m.group(0).decode("utf-8", "ignore"))
        except Exception:
            pass

    # UTF-16LE printable runs (common in some Windows-ish serialized blobs).
    patt = rb"(?:[\x20-\x7e]\x00){%d,}" % min_len
    for m in re.finditer(patt, data):
        try:
            out.append(m.group(0).decode("utf-16le", "ignore"))
        except Exception:
            pass

    return out


def _bounded_inflate(data: bytes, max_expand: int, *, gzip_format: bool = False) -> bytes:
    """Decompress with a hard output limit enforced BEFORE further allocation."""
    obj = zlib.decompressobj(16 + zlib.MAX_WBITS if gzip_format else zlib.MAX_WBITS)
    # Stream source chunks rather than presenting the whole compressed input.
    out = bytearray()
    for offset in range(0, len(data), 64 * 1024):
        pending = data[offset:offset + 64 * 1024]
        while pending:
            remain = max_expand + 1 - len(out)
            if remain <= 0:
                raise ValueError('compressed payload exceeds expansion limit')
            part = obj.decompress(pending, remain)
            out.extend(part)
            pending = obj.unconsumed_tail
            if len(out) > max_expand:
                raise ValueError('compressed payload exceeds expansion limit')
    # flush can also allocate output: demand no unused/unprocessed trailing data.
    if not obj.eof:
        raise ValueError('truncated compressed payload')
    return bytes(out)


def payload_variants(data: bytes, label: str, max_expand: int = 64_000_000):
    """Yield raw/ZIP/gzip/zlib payloads without unbounded decompression."""
    yield label, data
    if data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist():
                    if info.file_size > max_expand or info.is_dir():
                        continue
                    try:
                        with zf.open(info) as stream:
                            bounded = stream.read(max_expand + 1)
                            if len(bounded) <= max_expand:
                                yield f"{label}!{info.filename}", bounded
                    except Exception:
                        continue
        except Exception:
            pass
    if data[:2] == b"\x1f\x8b":
        try:
            yield label + '!gzip', _bounded_inflate(data, max_expand, gzip_format=True)
        except (ValueError, zlib.error):
            pass
    if len(data) >= 2 and data[0] == 0x78:
        try:
            yield label + '!zlib', _bounded_inflate(data, max_expand)
        except (ValueError, zlib.error):
            pass


def normalize_package(pkg: str) -> str:
    return pkg.strip().strip(".").lower()


def looks_like_module_package(pkg: str) -> bool:
    pkg = normalize_package(pkg)
    if not pkg or "." not in pkg:
        return False
    if any(pkg.startswith(p) for p in IGNORE_PREFIXES):
        return False

    # Package naming conventions documented by Cherry are lowercase and unique.
    # We keep com/org/net/io/etc packages, while excluding obvious host internals.
    if any(h in pkg for h in HOST_HINTS):
        # Do not reject com.cherryaudio.<module>; only reject deeper host-ish names.
        if pkg.count(".") >= 3:
            return False

    # Very generic internal-looking suffixes are poor module candidates.
    bad_tail = {
        "util", "utils", "common", "core", "api", "internal", "serialization",
        "serializer", "gui", "dsp", "model", "view", "controller", "resources"
    }
    tail = pkg.rsplit(".", 1)[-1]
    if tail in bad_tail and pkg.count(".") >= 3:
        return False
    return True


def candidate_packages_from_bytes(data: bytes) -> set[str]:
    found = set()
    for _label, payload in payload_variants(data, "payload"):
        for m in PACKAGE_RE.finditer(payload):
            pkg = normalize_package(m.group(1).decode("ascii", "ignore"))
            if looks_like_module_package(pkg):
                found.add(pkg)
    return found


def candidate_packages_from_path(path: Path) -> set[str]:
    found = set()

    # Folder/file names can themselves expose module package IDs.
    for part in path.parts:
        p = normalize_package(part)
        if re.fullmatch(r"[a-z][a-z0-9_]{1,63}(?:\.[a-z][a-z0-9_]{1,63}){2,}", p):
            if looks_like_module_package(p):
                found.add(p)

    try:
        data = path.read_bytes()
    except Exception:
        return found

    found |= candidate_packages_from_bytes(data)
    return found



def normalize_classpath(classpath: str) -> str:
    return classpath.strip().strip("/").replace("\\", "/").lower()


def looks_like_module_classpath(classpath: str) -> bool:
    cp = normalize_classpath(classpath)
    if cp.count("/") < 2:
        return False
    if any(cp.startswith(p) for p in RUNTIME_SLASH_PREFIXES):
        return False
    # Ignore obvious resource/file paths.
    if cp.endswith((
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".wav", ".aif", ".aiff",
        ".json", ".xml", ".txt", ".properties", ".class", ".jar"
    )):
        return False
    return True


def candidate_classpaths_from_bytes(data: bytes, marker_scoped: bool = False) -> set[str]:
    """
    Extract slash-separated Voltage module type strings.

    In presets we prefer marker-scoped extraction around `module-type` and
    `packageName`, because large ModuleStateData blobs may contain unrelated paths.
    In installed module files global extraction is useful as an additional index.
    """
    found = set()
    for _label, payload in payload_variants(data, "payload"):
        if marker_scoped:
            for marker in (b"module-type", b"packageName"):
                for mm in re.finditer(marker, payload):
                    # Java serialization places the next string very close to the key.
                    window = payload[mm.end(): mm.end() + 768]
                    m = CLASS_PATH_RE.search(window)
                    if m:
                        cp = m.group(1).decode("ascii", "ignore")
                        if looks_like_module_classpath(cp):
                            found.add(cp.replace("\\", "/"))
        else:
            for m in CLASS_PATH_RE.finditer(payload):
                cp = m.group(1).decode("ascii", "ignore")
                if looks_like_module_classpath(cp):
                    found.add(cp.replace("\\", "/"))
    return found


def module_namespace(classpath: str) -> str:
    """
    Return the package namespace corresponding to a preset module-type.

    Normal case:
      com/cherryaudio/lfo/LFO -> com.cherryaudio.lfo

    Older short form:
      com/cherryaudio/drumOscillator -> com.cherryaudio.drumoscillator
    """
    parts = normalize_classpath(classpath).split("/")
    if len(parts) >= 4:
        parts = parts[:-1]
    return ".".join(parts)


def canonical_package_from_classpath(classpath: str) -> str:
    parts = normalize_classpath(classpath).split("/")
    ns = module_namespace(classpath)
    if len(parts) >= 4:
        return f"{ns}.{parts[-1]}.module"
    # For old short-form paths the actual class name may differ. This value is
    # only a stable report key if no installed package can resolve it.
    return f"{ns}.module"


def installed_namespaces_from_packages(packages: set[str]) -> set[str]:
    namespaces = set()
    for pkg in packages:
        p = normalize_package(pkg)
        if not p.endswith(".module"):
            continue
        bits = p.split(".")
        if len(bits) >= 4:
            # package IDs are normally <namespace>.<class>.module
            namespaces.add(".".join(bits[:-2]))
    return namespaces


# Historical class/package exceptions must be added here only after verifying
# the identity; merely sharing a namespace is NOT evidence of installation.
VERIFIED_INSTALLED_ALIASES: dict[str, str] = {}


def resolve_installed_package(
    classpath: str,
    installed_packages: set[str],
    installed_namespaces: set[str],
) -> tuple[bool, str, str]:
    """Exact identity or explicit confirmed alias only; never infer ownership by namespace."""
    canonical = canonical_package_from_classpath(classpath)
    if canonical in installed_packages:
        return True, canonical, 'exact-package'
    alias = VERIFIED_INSTALLED_ALIASES.get(normalize_classpath(classpath))
    if alias and alias in installed_packages:
        return True, alias, 'verified-alias'
    # Keep the class-specific missing identity even if the namespace is installed.
    return False, canonical, 'missing'


def humanize_camel(text: str) -> str:
    text = text.replace("_", " ").replace("-", " ")
    text = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", text)
    text = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", " ", text)
    text = re.sub(r"(?<=[A-Za-z])(?=\d)|(?<=\d)(?=[A-Za-z])", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def display_name_from_classpath(classpath: str) -> str:
    parts = classpath.replace("\\", "/").strip("/").split("/")
    if not parts:
        return classpath
    name = humanize_camel(parts[-1])
    # Keep developer prefixes in class names for reliable local identification.
    return name or parts[-1]


def nearby_display_hint(data: bytes, package_id: str) -> str:
    """
    Best-effort human-readable module-name hint from strings near a package ID.
    It is deliberately conservative; package_id remains the canonical key.
    """
    needle = package_id.encode("ascii", "ignore")
    pos = data.find(needle)
    if pos < 0:
        return humanize_tail(package_id)

    chunk = data[max(0, pos - 768): min(len(data), pos + len(needle) + 768)]
    strings = printable_strings(chunk, 3)

    def score(s: str) -> tuple:
        s2 = s.strip()
        if not s2 or s2.lower() == package_id:
            return (-999, 999)
        if re.search(r"[a-z][a-z0-9_]{1,63}(?:\.[a-z][a-z0-9_]{1,63}){2,}", s2.lower()):
            return (-100, len(s2))
        if "." in s2 and " " not in s2:
            return (-100, len(s2))
        if len(s2) > 70:
            return (-50, len(s2))
        if re.fullmatch(r"[-+0-9.eE]+", s2):
            return (-50, len(s2))
        if any(x in s2.lower() for x in (
            "java", "class", "serial", "package", "moduleid", "module_id",
            "voltagepreset", "http://", "https://", "\\", "/"
        )):
            return (-30, len(s2))

        points = 0
        if " " in s2:
            points += 5
        if any(c.isupper() for c in s2):
            points += 3
        if 3 <= len(s2) <= 35:
            points += 3
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 '&()+_\-./]{2,60}", s2):
            points += 2
        return (points, -len(s2))

    ranked = sorted(strings, key=score, reverse=True)
    if ranked and score(ranked[0])[0] >= 5:
        return ranked[0].strip()
    return humanize_tail(package_id)


def humanize_tail(package_id: str) -> str:
    tail = package_id.rsplit(".", 1)[-1]
    tail = tail.replace("_", " ").replace("-", " ")
    # Split digit boundaries.
    tail = re.sub(r"(?<=[A-Za-z])(?=\d)|(?<=\d)(?=[A-Za-z])", " ", tail)
    return " ".join(w.capitalize() for w in tail.split())


def scan_installed_modules(
    voltage_root: Path,
    diagnostics: list[str],
) -> tuple[set[str], set[str], set[str]]:
    module_root = voltage_root / "Modules"
    installed_packages: set[str] = set()
    installed_classpaths: set[str] = set()

    diagnostics.append(f"Voltage root: {voltage_root}")
    diagnostics.append(f"Module root:  {module_root}")

    if not module_root.exists():
        diagnostics.append("WARNING: Modules folder does not exist.")
        return installed_packages, set(), installed_classpaths

    files = [p for p in module_root.rglob("*") if p.is_file()]
    diagnostics.append(f"Module files found: {len(files)}")

    for path in files:
        try:
            # Path names and file payload can expose package IDs.
            installed_packages |= {
                normalize_package(part) for part in path.parts
                if looks_like_module_package(part)
            }
            raw = path.read_bytes()
            installed_packages |= candidate_packages_from_bytes(raw)
            installed_classpaths |= {
                normalize_classpath(cp)
                for cp in candidate_classpaths_from_bytes(raw, marker_scoped=False)
            }
        except Exception as exc:
            diagnostics.append(f"Could not inspect module file: {path} :: {exc}")

    # Only *.module-style packages participate in module identity matching.
    installed_module_packages = {p for p in installed_packages if p.endswith(".module")}
    namespaces = installed_namespaces_from_packages(installed_module_packages)

    diagnostics.append(f"Candidate installed package IDs: {len(installed_packages)}")
    diagnostics.append(f"Installed *.module package IDs: {len(installed_module_packages)}")
    diagnostics.append(f"Installed module namespaces: {len(namespaces)}")
    diagnostics.append(f"Installed slash class paths: {len(installed_classpaths)}")

    return installed_module_packages, namespaces, installed_classpaths


def scan_preset(
    path: Path,
    installed_packages: set[str],
    installed_namespaces: set[str],
    installed_classpaths: set[str],
    diagnostics: list[str],
    cached_classpaths: Optional[list[str]] = None,
    recorded_classpaths: Optional[list[str]] = None,
) -> list[Dependency]:
    raw = None
    if cached_classpaths is not None:
        classpaths = set(cached_classpaths)
    else:
        try:
            raw = path.read_bytes()
        except Exception as exc:
            diagnostics.append(f"ERROR reading preset {path}: {exc}")
            return []
        # Serialized Voltage identities follow `module-type` / `packageName`.
        classpaths = candidate_classpaths_from_bytes(raw, marker_scoped=True)
        if not classpaths:
            classpaths = candidate_classpaths_from_bytes(raw, marker_scoped=False)
        if recorded_classpaths is not None:
            recorded_classpaths.extend(sorted(classpaths, key=str.lower))

    deps: list[Dependency] = []
    for cp in sorted(classpaths, key=str.lower):
        cp_norm = normalize_classpath(cp)
        installed, package_id, method = resolve_installed_package(
            cp, installed_packages, installed_namespaces
        )

        # Exact slash class-path hit is even stronger evidence.
        if cp_norm in installed_classpaths:
            installed = True
            method = "exact-classpath"

        hint = display_name_from_classpath(cp)
        confidence = "high" if method in {"exact-classpath", "exact-package", "verified-alias"} else (
            "medium" if installed else "high"
        )

        deps.append(Dependency(
            module_type=cp,
            package_id=package_id,
            display_hint=hint,
            installed=installed,
            confidence=confidence,
        ))

    if not deps:
        if raw is None:
            try:
                raw = path.read_bytes()
            except OSError:
                raw = b""
        diagnostics.append(
            f"NO MODULE TYPES: {path} | size={len(raw)} | "
            f"magic={raw[:16].hex(' ')}"
        )
        ss = printable_strings(raw[: min(len(raw), 256_000)], 6)[:80]
        if ss:
            diagnostics.append("  First readable strings: " + " | ".join(ss))
    else:
        missing = sum(not d.installed for d in deps)
        diagnostics.append(
            f"PRESET OK: {path.name} | module_types={len(deps)} | missing={missing}"
        )

    return deps


# Valid states are intentionally explicit. A recognized system-only preset is
# NOT an error simply because there are no third-party module dependencies.
VERIFIED_PARSE_STATES = frozenset({'ok', 'ok-system-only'})


def is_verified_parse(state: str) -> bool:
    return state in VERIFIED_PARSE_STATES


def _vm_short_string(data: bytes, field: bytes) -> Optional[bytes]:
    """Read the *typed, length-delimited* short string used by native VM records.

    This small decoder deliberately does not claim to support all native VM
    formats; it is used only to verify the known I/O-only layout below.
    """
    marker = field + b'\x00\x01'
    if data.count(marker) != 1:
        return None
    at = data.index(marker) + len(marker)
    if at + 2 > len(data):
        return None
    size = data[at]
    if size < 2 or data[at + 1] != 5 or at + 1 + size > len(data):
        return None
    record = data[at + 2:at + 1 + size]
    if not record.endswith(b'\x00'):
        return None
    return record[:-1]


def is_recognized_system_only_preset(data: bytes) -> bool:
    """Conservatively recognize the complete I/O-only VM record layout.

    Zero module types alone never establishes validity. This is a *narrow*
    structural recognition rule, verified against EZ Daw Recorder. Other VM
    file-version layouts without dependencies remain unverified until studied.
    """
    if not (512 <= len(data) <= 2 * 1024 * 1024):
        return False
    if not data.startswith(b'main\x00\x01\x04'):
        return False
    # Native final floating-point control value: 0x09 length, 0x04 type,
    # 8 payload bytes and a terminating NUL. This rejects truncated files.
    final_field = b'buttonText4-value\x00\x01\x09\x04'
    if data.count(final_field) != 1 or data.rfind(final_field) != len(data) - len(final_field) - 9 or data[-1:] != b'\x00':
        return False
    if data.count(b'cabinets\x00\x00\x01\x01') != 1:
        return False
    # Require exactly one cabinet and exactly one serialized module: the VM I/O
    # Panel. A second or unknown module record cannot slip through as complete.
    cabinets = re.findall(rb'cabinet_\d+\x00', data)
    modules = re.findall(rb'module_\d+\x00', data)
    if cabinets != [b'cabinet_0\x00'] or modules != [b'module_0\x00']:
        return False
    if b'isIoModuleCabinet\x00\x01\x01\x02' not in data:
        return False
    if _vm_short_string(data, b'module-type') != b'voltage/system/IOPanel':
        return False
    module_id = _vm_short_string(data, b'module-id')
    if not module_id or not re.fullmatch(rb'[0-9a-fA-F]{32}', module_id):
        return False
    mandatory = (
        b'preset_File_Version\x00', b'presetName\x00', b'busManager\x00',
        b'ModuleStateData\x00', b'cables\x00', b'controllerMappings\x00',
        b'performanceNames\x00',
    )
    positions = [data.find(key) for key in mandatory]
    if -1 in positions or positions != sorted(positions):
        return False
    # Native cables must refer to the only serialized module. Refuse unverified
    # connections to a missing/other module rather than claiming completeness.
    for field in (b'j1mod', b'j2mod'):
        for match in re.finditer(re.escape(field) + rb'\x00\x01', data):
            at = match.end()
            if data[at:at + 2] != b'\x22\x05' or data[at + 2:at + 34] != module_id or data[at + 34:at + 35] != b'\x00':
                return False
    # A known terminal record, rather than a merely recognizable/truncated
    # header, is required for confident recognition.
    return True


def classify_parse_state(path: Path, deps: list[Dependency]) -> str:
    """Distinguish valid modules, recognized system-only files and failures."""
    try:
        with path.open('rb') as f:
            head = f.read(4096)
    except OSError:
        return 'read-error'
    if not head:
        return 'empty-file'
    if deps:
        return 'ok'
    if (head.startswith(b'main\x00') and b'preset_File_Version' in head
            and b'cabinets' in head and b'module-type' in head
            and b'voltage/system/IOPanel' in head):
        try:
            # For a known zero-module native file, confirm the *whole* layout;
            # do not infer success from a couple of marker strings.
            if path.stat().st_size <= 2 * 1024 * 1024 and is_recognized_system_only_preset(path.read_bytes()):
                return 'ok-system-only'
        except OSError:
            return 'read-error'
        return 'native-system-only-candidate'
    if head.startswith(b'main\x00') or b'preset_File_Version' in head:
        return 'unverified-native-empty'
    return 'unrecognized-format'


def count_module_instances(path: Path) -> Optional[int]:
    """Count serialized module-type records; distinct types remain separate.

    Count is withheld when records cannot be positively identified.
    """
    try:
        with path.open('rb') as f:
            raw = f.read()
        count = 0
        for marker in re.finditer(rb'module-type', raw):
            m = CLASS_PATH_RE.search(raw[marker.end():marker.end() + 768])
            if m and looks_like_module_classpath(m.group(1).decode('ascii', 'ignore')):
                count += 1
        return count if count else None
    except (OSError, ValueError):
        return None


def printable_strings_with_offsets(data: bytes, min_len: int = 3) -> list[tuple[int, str]]:
    """Printable ASCII strings with byte offsets; useful for serialized record boundaries."""
    out: list[tuple[int, str]] = []
    rx = re.compile(rb"[\x20-\x7e]{" + str(max(1, min_len)).encode("ascii") + rb",}")
    for m in rx.finditer(data):
        out.append((m.start(), m.group(0).decode("ascii", "ignore")))
    return out


def voltage_module_records(raw: bytes) -> list[dict]:
    """
    Recover serialized module records from a .voltagepreset.

    This is intentionally lightweight: `module-type` is followed by the Java
    class path, and ModuleStateData belongs to that module until the next module
    record. This is enough for .modpreset state/schema fingerprinting.
    """
    strings = printable_strings_with_offsets(raw, 3)
    starts: list[tuple[int, str]] = []
    for i, (off, s) in enumerate(strings):
        if s.lower() != "module-type":
            continue
        cp = ""
        for _off2, s2 in strings[i + 1:i + 8]:
            if looks_like_module_classpath(s2):
                cp = s2.replace("\\", "/")
                break
        if cp:
            starts.append((off, cp))

    records: list[dict] = []
    for i, (start, cp) in enumerate(starts):
        end = starts[i + 1][0] if i + 1 < len(starts) else len(raw)
        state_start = raw.find(b"ModuleStateData", start, end)
        state_end = -1
        state = b""
        if state_start >= 0:
            state_end = raw.find(b"Module_Notes", state_start, end)
            if state_end < 0:
                state_end = end
            state = raw[state_start:state_end]
        records.append({
            "module_type": cp,
            "start": start,
            "end": end,
            "state_start": state_start,
            "state_end": state_end,
            "state": state,
        })
    return records


_MODPRESET_GENERIC_KEYS = {
    "modulestatedata", "bvariationsaffectthismodule", "bypassed",
    "module_notes", "note0", "text", "style", "bounds",
}


def modpreset_state_core(raw: bytes) -> bytes:
    start = raw.find(b"ModuleStateData")
    if start < 0:
        return b""
    end = raw.find(b"Module_Notes", start)
    if end < 0:
        end = len(raw)
    return raw[start:end]


def state_schema(state: bytes) -> set[str]:
    out = set()
    for _off, s in printable_strings_with_offsets(state, 3):
        key = re.sub(r"^[^A-Za-z_]+", "", s.strip())
        low = key.lower()
        if low in _MODPRESET_GENERIC_KEYS:
            continue
        # State identifiers are predominantly compact Java-ish property names.
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_ .-]{1,80}", key):
            out.add(key)
    return out


def resolve_modpreset_target(
    path: Path,
    sibling_voltagepresets: list[Path],
    all_voltagepresets: list[Path],
    voltage_record_cache: dict[Path, list[dict]],
    installed_packages: set[str],
    installed_namespaces: set[str],
    installed_classpaths: set[str],
    diagnostics: list[str],
) -> ModPresetTarget:
    try:
        raw = path.read_bytes()
    except Exception as exc:
        diagnostics.append(f"MODPRESET ERROR: {path} :: {exc}")
        return ModPresetTarget(evidence=f"read error: {exc}")

    core = modpreset_state_core(raw)
    if not core:
        diagnostics.append(f"MODPRESET UNRESOLVED: {path.name} | no ModuleStateData")
        return ModPresetTarget(evidence="no ModuleStateData block")

    schema = state_schema(core)

    def finish(cp: str, method: str, confidence: str, evidence: str, vp: Path) -> ModPresetTarget:
        installed, pkg, match_method = resolve_installed_package(
            cp, installed_packages, installed_namespaces
        )
        if normalize_classpath(cp) in installed_classpaths:
            installed = True
            match_method = "exact-classpath"
        name = display_name_from_classpath(cp)
        diagnostics.append(
            f"MODPRESET RESOLVED: {path.name} -> {cp} | {method} | {confidence}"
        )
        return ModPresetTarget(
            target_module_type=cp,
            package_id=pkg,
            module_name=name,
            installed=installed,
            resolution_method=method,
            confidence=confidence,
            evidence=evidence + (f"; local identity: {match_method}" if match_method else ""),
            matched_voltagepreset=str(vp),
        )

    # 1) Exact ModuleStateData match in sibling full presets.
    for vp in sibling_voltagepresets:
        for rec in voltage_record_cache.get(vp, []):
            stable_core = core[:-1] if len(core) > 128 else core
            if rec["state"] and rec["state"].startswith(stable_core):
                return finish(
                    rec["module_type"], "exact-sibling-state", "exact",
                    "ModuleStateData matches sibling .voltagepreset byte-for-byte", vp
                )

    # 2) Exact state match anywhere else in the scanned library.
    sibling_set = set(sibling_voltagepresets)
    for vp in all_voltagepresets:
        if vp in sibling_set:
            continue
        for rec in voltage_record_cache.get(vp, []):
            stable_core = core[:-1] if len(core) > 128 else core
            if rec["state"] and rec["state"].startswith(stable_core):
                return finish(
                    rec["module_type"], "exact-library-state", "high",
                    "ModuleStateData matches another scanned .voltagepreset byte-for-byte", vp
                )

    # 3) Parameter-schema fingerprint. Prefer siblings, then the wider library.
    if schema:
        candidates: list[tuple[float, int, Path, dict, set[str]]] = []
        ordered = list(sibling_voltagepresets) + [p for p in all_voltagepresets if p not in sibling_set]
        for vp in ordered:
            for rec in voltage_record_cache.get(vp, []):
                if not rec["state"]:
                    continue
                rs = state_schema(rec["state"])
                if not rs:
                    continue
                inter = schema & rs
                coverage = len(inter) / max(1, len(schema))
                specificity = len(inter)
                # Slight sibling preference only after schema quality.
                sibling_bonus = 0.015 if vp in sibling_set else 0.0
                candidates.append((coverage + sibling_bonus, specificity, vp, rec, rs))
        if candidates:
            candidates.sort(key=lambda x: (x[0], x[1]), reverse=True)
            score, specificity, vp, rec, rs = candidates[0]
            raw_cov = len(schema & rs) / max(1, len(schema))
            # Require multiple distinctive identifiers so generic state keys
            # cannot resolve a target by accident.
            if raw_cov >= 0.90 and specificity >= 4:
                return finish(
                    rec["module_type"],
                    "schema-sibling" if vp in sibling_set else "schema-library",
                    "high",
                    f"parameter schema coverage {raw_cov:.0%} ({specificity}/{len(schema)} keys)",
                    vp,
                )
            if raw_cov >= 0.70 and specificity >= 6:
                return finish(
                    rec["module_type"],
                    "schema-sibling" if vp in sibling_set else "schema-library",
                    "medium",
                    f"parameter schema coverage {raw_cov:.0%} ({specificity}/{len(schema)} keys)",
                    vp,
                )

    diagnostics.append(
        f"MODPRESET UNRESOLVED: {path.name} | state_bytes={len(core)} | schema_keys={len(schema)}"
    )
    return ModPresetTarget(
        evidence=f"no convincing state/schema match; {len(schema)} distinctive state keys"
    )


def write_modpreset_csv(
    out_dir: Path,
    scan_root: Path,
    targets: dict[Path, ModPresetTarget],
) -> Path:
    path_out = out_dir / "modpreset_targets.csv"
    with path_out.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow([
            "modpreset", "relative_path", "target_module_type", "package_id",
            "module_name", "installed", "resolution_method", "confidence",
            "matched_voltagepreset", "evidence",
        ])
        for path in sorted(targets, key=lambda p: str(p).lower()):
            t = targets[path]
            matched = t.matched_voltagepreset
            if matched:
                try:
                    matched = str(Path(matched).relative_to(scan_root))
                except Exception:
                    pass
            w.writerow([
                path.name, str(path.relative_to(scan_root)), t.target_module_type,
                t.package_id, t.module_name, "yes" if t.installed else ("NO" if t.package_id else ""),
                t.resolution_method, t.confidence, matched, t.evidence,
            ])
    return path_out


# ---------------------------------------------------------------------------
# Experimental preset behavior classifier (v0.5)
# ---------------------------------------------------------------------------

_CABLE_MARKERS = (
    "cable", "connection", "connect", "source jack", "destination jack",
    "sourcejack", "destinationjack", "jack id", "jack-id", "jackid",
    "output jack", "input jack", "fromjack", "tojack", "wire", "cable bus",
)

_HOST_MIDI_PATTERNS = (
    r"midi\s*(?:/|[-_ ]+)\s*from\s*host", r"midifromhost", r"midi_from_host",
    r"from\s*host.*midi",
)
_HOST_PITCH_PATTERNS = (
    r"poly\s*pitch", r"polypitch", r"pitch\s*(?:cv\s*)?(?:out|output)",
    r"pitch\s*output\s*jack", r"pitchcvout", r"cv\s*sources.*pitch",
)
_HOST_GATE_PATTERNS = (
    r"poly\s*gate", r"polygate", r"gate\s*(?:cv\s*)?(?:out|output)",
    r"gate\s*output\s*jack", r"gatecvout", r"cv\s*sources.*gate",
)
_HOST_TRIGGER_PATTERNS = (
    r"trig(?:ger)?\s*(?:cv\s*)?(?:out|output)", r"trigger\s*output\s*jack",
    r"cv\s*sources.*trig",
)
_HOST_AUDIO_PATTERNS = (
    r"audio\s*(?:in|input|sources?)\s*(?:from\s*)?host",
    r"audio\s*sources", r"audiofromhost", r"audioinputfromhost",
)
_HOST_TRANSPORT_PATTERNS = (
    r"sync\s*out", r"play\s*gate", r"transport.*play", r"transport.*stop",
)
_MAIN_OUT_PATTERNS = (
    r"main\s*outs?\s*(?:to\s*)?host", r"mainout(?:put)?s?", r"main\s*out",
    r"aux\s*outs?\s*(?:to\s*)?host",
)

# Cherry documents these voice modules as using normalized/invisible I/O-panel
# Pitch/Gate routing. Keep this list intentionally conservative.
# Exact package-role overrides learned from the factory control set and
# cross-checked against module documentation.
#
# Package IDs are preferable to broad name heuristics here: they let us teach
# the classifier about known special modules without making unrelated modules
# with similar names inherit the same behavior.
_NORMALIZED_PLAYABLE_PACKAGE_IDS = {
    # Cherry documents both SEM modules as receiving I/O-panel Pitch/Gate via
    # invisible normalled connections.
    "com.cherryaudio.sem.synthesizerexpandermodule.module",
    "com.cherryaudio.polysem.polyssynthesizerexpandermodule.module",
}

_STRONG_AUTONOMOUS_PACKAGE_IDS = {
    # Request For Music: exact sequencer/generative controllers.
    "com.requestformusic.f_seq.f_seq.module",
    "com.requestformusic.f_genr8.f_genr8.module",

    # Evidence-backed timing/sequencer roles from the factory control set.
    "com.collidermodular.seq.gaten64.gatenouveau64.module",
    "com.dmta.behemoth.dmtbehemoth.module",
    "com.m4.bittrigseq.bittrigseq.module",
    "com.m4.ops.ops.module",
    "com.monkeybusinessaudio.probably1216.probably1216.module",
    "com.s_fxr_w.r_microclk.r_microclk.module",
    "com.s_fxr_w.r_microstp.r_microstp.module",

    # Cherry's canonical 96 PPQ timing source.
    "com.cherryaudio.syncgenerator.syncgenerator.module",

    # P.moon Flummi is a real-time bouncing-ball CV generator.
    "com.polymond.flummi.flummi.module",

    # Benard autonomous/continuously evolving CV generators.
    "com.benard.quantussycell.quantussycell.module",
    "com.benard.lfomatrix.lfomatrix.module",
    "com.benard.logisticmap.logisticmap.module",
    "com.benard.lorenzattractor.lorenzattractor.module",
    "com.benard.slothlfo.slothlfo.module",
    "com.benard.polyslothlfo.polyslothlfo.module",
    "com.benard.octaturelfo.octaturelfo.module",
    "com.benard.phaseoffsetpolylfo.phaseoffsetpolylfo.module",
    "com.benard.minipolylfo.minipolylfo.module",
    "com.benard.quadlfo.quadlfo.module",

    # Benard modules explicitly described as drone/noise sources.
    "com.benard.booleandrone.booleandrone.module",
    "com.benard.breakpointoscillator.breakpointoscillator.module",
    "com.benard.squarenoise.squarenoise.module",
    "com.benard.fbnoise.fbnoise.module",
    "com.benard.switchdrone.switchdrone.module",

    # v0.6.2 verified sequencers.
    "com.m4.turingplus.turingplus.module",
    "com.aarnville.chordseq.chordseq.module",
}

_VOICE_SOURCE_PACKAGE_IDS = {
    # Current F_SYN metadata categorizes these as Sources; in the factory
    # patches they are used as actual sound-generating percussion/noise blocks.
    "com.requestformusic.f_perc.f_perc.module",
    "com.requestformusic.f_noise.f_noise.module",
    "com.requestformusic.f_noisex2.f_noisex2.module",

    # Synthetic Future X R_Ware Micro drum abbreviations do not contain the
    # English words kick/snare/hat, so teach the exact source IDs explicitly.
    "com.s_fxr_w.r_microhht.r_microhht.module",
    "com.s_fxr_w.r_microsnr.r_microsnr.module",
    "com.s_fxr_w.r_microkck.r_microkck.module",

    # Benard Store metadata explicitly identifies these as drone/noise sources.
    "com.benard.booleandrone.booleandrone.module",
    "com.benard.breakpointoscillator.breakpointoscillator.module",
    "com.benard.squarenoise.squarenoise.module",
    "com.benard.fbnoise.fbnoise.module",
    "com.benard.switchdrone.switchdrone.module",

    # v0.6.2 exact oscillator/source identities.
    "com.requestformusic.rfm_2vco.rfm_2vco.module",
    "com.nrgzr78.dualoscillator.nrgzr78_dualoscillator.module",
}

_NORMALIZED_PLAYABLE_PATTERNS = (
    r"(?:^|[/._-])dco[-_ ]?60(?:$|[/._-])",
    r"(?:^|[/._-])synth[-_ ]?voice(?:$|[/._-])",
    r"synthvoice",
)

_AUTONOMOUS_KEYWORDS = (
    "sequencer", "sequence", "seq", "clock", "euclid", "euclidean", "random",
    "generative", "beats", "song control", "songcontrol", "rhythm", "arpeggiator",
    "arp", "turing", "probability", "chaos", "sample hold", "sampleandhold",
    "sample & hold", "trigger generator", "gate generator", "pattern",
)
# LFO alone is intentionally NOT enough to call a patch self-running.
_STRONG_AUTONOMOUS_KEYWORDS = (
    "sequencer", "sequence", "clock", "euclid", "euclidean", "beats",
    "song control", "songcontrol", "rhythm sequencer", "drum sequencer",
    "generative", "turing", "pattern generator",
)
_VOICE_KEYWORDS = (
    "oscillator", "osc", "synth", "voice", "sampler", "drum", "percussion",
    "wavetable", "granular", "vco", "physical model", "plugin host", "plug-in host",
    "kick", "snare", "cymbal", "hi-hat", "hihat", " hats", "tom", "rimshot",
    "rim shot", "maracas", "clap", "pluck", "bell", "chime",
    "tone generator", "noise generator", "noise source", "bass drum", "808",
)

def _norm_behavior_text(s: str) -> str:
    return re.sub(r"\s+", " ", s.lower()).strip()

def _pattern_hits(text: str, patterns: tuple[str, ...]) -> list[str]:
    hits = []
    for patt in patterns:
        if re.search(patt, text, re.I | re.S):
            hits.append(patt)
    return hits

def _strong_endpoint_hit(text: str, patterns: tuple[str, ...], radius: int = 360) -> tuple[bool, list[str]]:
    # Strong evidence requires an I/O token near serialized cable/jack language.
    hits = []
    marker_re = re.compile("|".join(re.escape(x) for x in _CABLE_MARKERS), re.I)
    for patt in patterns:
        for m in re.finditer(patt, text, re.I | re.S):
            lo = max(0, m.start() - radius)
            hi = min(len(text), m.end() + radius)
            if marker_re.search(text[lo:hi]):
                hits.append(patt)
                break
    return bool(hits), hits

def _behavior_module_names(deps: list[Dependency]) -> list[str]:
    return [f"{d.display_hint} {d.module_type} {d.package_id}".lower() for d in deps]

LARGE_BEHAVIOR_THRESHOLD = 8 * 1024 * 1024


def _large_preset_behavior_stream(path: Path) -> tuple[str, int]:
    """Keep small topology/endpoint windows, not hundreds of MB of embedded state.

    This fast path is deliberately restricted to oversized files. For precise
    legacy comparison on a specific file, use --full-behavior-scan.
    """
    size = path.stat().st_size
    windows = [(0, min(size, 2 * 1024 * 1024))]
    if size > 3 * 1024 * 1024:
        windows.append((max(0, size - 512 * 1024), size))
    anchors = (b'IOPanel', b'ioPanel', b'cable', b'Cable', b'jack', b'Jack',
               b'Transport', b'transport', b'FromHost', b'fromHost',
               b'MainOut', b'mainOut', b'SyncOut', b'syncOut',
               b'AudioFromHost', b'MIDIFromHost')
    with path.open('rb') as f:
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            for token in anchors:
                pos = 0
                sampled = 0
                while sampled < 500:
                    pos = mm.find(token, pos)
                    if pos < 0:
                        break
                    windows.append((max(0, pos - 640), min(size, pos + len(token) + 640)))
                    sampled += 1
                    pos += len(token)
            windows.sort()
            merged = []
            for start, end in windows:
                if merged and start <= merged[-1][1]:
                    merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
                else:
                    merged.append((start, end))
            # Hard limit on retained behavioral evidence. The omitted opaque
            # data never becomes a giant Python string allocation.
            retained = 0
            pieces = []
            for start, end in merged:
                if retained >= 12 * 1024 * 1024:
                    break
                part = mm[start:min(end, start + 12 * 1024 * 1024 - retained)]
                pieces.extend(printable_strings(part, 3))
                retained += len(part)
    return _norm_behavior_text(' | '.join(pieces)), retained


def analyze_preset_behavior(path: Path, deps: list[Dependency], diagnostics: list[str],
                            full_scan: bool = False) -> BehaviorAnalysis:
    # Experimental topology/role classifier. It prefers serialized I/O-panel
    # cable evidence, then uses conservative module-role inference.
    try:
        large_mode = not full_scan and path.stat().st_size > LARGE_BEHAVIOR_THRESHOLD
        if large_mode:
            stream, retained = _large_preset_behavior_stream(path)
            behavior_streams = [stream]
            diagnostics.append(f"BEHAVIOR METADATA WINDOWS: {path.name} | retained={retained} bytes | full_size={path.stat().st_size}")
        else:
            raw = path.read_bytes()
    except Exception as exc:
        return BehaviorAnalysis(evidence=f"Could not read preset for behavior scan: {exc}")

    # Keep each payload's serialized string stream independent and preserve
    # duplicate strings. Voltage cable records can repeat jack/endpoint tokens;
    # v0.5.1 globally deduplicated them, accidentally destroying the local
    # adjacency used by strong cable detection. The raw preset stream is always
    # first, with decompressed payloads used only as additional evidence.
    if not large_mode:
        behavior_streams = []
        for _payload_name, payload in payload_variants(raw, path.name):
            payload_strings = printable_strings(payload, 3)
            if payload_strings:
                behavior_streams.append(
                    _norm_behavior_text(" | ".join(payload_strings))
                )

    if not behavior_streams:
        behavior_streams = [""]

    joined = " || PAYLOAD || ".join(behavior_streams)
    evidence = []

    def strong_any(patterns: tuple[str, ...]) -> bool:
        return any(_strong_endpoint_hit(stream, patterns)[0] for stream in behavior_streams)

    midi_strong = strong_any(_HOST_MIDI_PATTERNS)
    pitch_strong = strong_any(_HOST_PITCH_PATTERNS)
    gate_strong = strong_any(_HOST_GATE_PATTERNS)
    trig_strong = strong_any(_HOST_TRIGGER_PATTERNS)
    audio_strong = strong_any(_HOST_AUDIO_PATTERNS)
    transport_strong = strong_any(_HOST_TRANSPORT_PATTERNS)
    main_strong = strong_any(_MAIN_OUT_PATTERNS)

    midi_weak = any(_pattern_hits(stream, _HOST_MIDI_PATTERNS) for stream in behavior_streams)
    pitch_weak = any(_pattern_hits(stream, _HOST_PITCH_PATTERNS) for stream in behavior_streams)
    gate_weak = any(_pattern_hits(stream, _HOST_GATE_PATTERNS) for stream in behavior_streams)
    trig_weak = any(_pattern_hits(stream, _HOST_TRIGGER_PATTERNS) for stream in behavior_streams)
    audio_weak = any(_pattern_hits(stream, _HOST_AUDIO_PATTERNS) for stream in behavior_streams)
    transport_weak = any(_pattern_hits(stream, _HOST_TRANSPORT_PATTERNS) for stream in behavior_streams)
    main_weak = any(_pattern_hits(stream, _MAIN_OUT_PATTERNS) for stream in behavior_streams)

    note_score = 0
    if midi_strong:
        note_score += 4; evidence.append("MIDI From Host cable/jack evidence")
    elif midi_weak:
        note_score += 1; evidence.append("MIDI From Host token (weak)")
    if pitch_strong:
        note_score += 2; evidence.append("host Pitch cable/jack evidence")
    elif pitch_weak:
        note_score += 1
    if gate_strong:
        note_score += 2; evidence.append("host Gate cable/jack evidence")
    elif gate_weak:
        note_score += 1
    if trig_strong:
        note_score += 2
        evidence.append("host Trigger cable/jack evidence")
    elif trig_weak:
        evidence.append("host Trigger token (weak)")
    if (pitch_weak and gate_weak) and not (pitch_strong or gate_strong):
        note_score += 1

    audio_score = 3 if audio_strong else (1 if audio_weak else 0)
    if audio_strong:
        evidence.append("Audio From Host cable/jack evidence")
    elif audio_weak:
        evidence.append("Audio From Host token (weak)")

    transport = transport_strong or transport_weak
    if transport_strong:
        evidence.append("host Transport/Sync cable evidence")

    main_score = 2 if main_strong else (1 if main_weak else 0)
    if main_strong:
        evidence.append("Main/Aux Out To Host cable evidence")

    module_names = _behavior_module_names(deps)
    joined_modules = " | ".join(module_names)
    dep_package_ids = {d.package_id for d in deps}
    normalized_pkg_hits = dep_package_ids & _NORMALIZED_PLAYABLE_PACKAGE_IDS
    normalized_hint = bool(normalized_pkg_hits) or any(
        re.search(p, joined_modules, re.I)
        for p in _NORMALIZED_PLAYABLE_PATTERNS
    )
    if normalized_hint:
        note_score = max(note_score, 2)
        if normalized_pkg_hits:
            evidence.append(
                "documented normalized-playable module: "
                + ", ".join(
                    d.display_hint for d in deps
                    if d.package_id in normalized_pkg_hits
                )
            )
        else:
            evidence.append("known normalized-playable voice module")

    autonomous_names = []
    strong_auto = 0
    weak_auto = 0
    voice_names = []
    for d in deps:
        desc = f"{d.display_hint} {d.module_type} {d.package_id}".lower()

        if d.package_id in _STRONG_AUTONOMOUS_PACKAGE_IDS:
            strong_auto += 1
            autonomous_names.append(d.display_hint)
        elif any(k in desc for k in _STRONG_AUTONOMOUS_KEYWORDS):
            strong_auto += 1
            autonomous_names.append(d.display_hint)
        elif any(k in desc for k in _AUTONOMOUS_KEYWORDS):
            weak_auto += 1
            autonomous_names.append(d.display_hint)

        if (
            d.package_id in _VOICE_SOURCE_PACKAGE_IDS
            or any(k in desc for k in _VOICE_KEYWORDS)
        ):
            voice_names.append(d.display_hint)

    autonomous_score = min(6, strong_auto * 2 + min(2, weak_auto))
    if transport and strong_auto:
        autonomous_score += 1
    if autonomous_names:
        evidence.append("autonomous/timing modules: " + ", ".join(dict.fromkeys(autonomous_names[:6])))

    host_note = note_score >= 2
    host_audio = audio_score >= 2
    main_audio = main_score >= 2

    preset_type = "Ambiguous"
    confidence = "low"
    playable = False
    self_running = False

    if host_audio:
        preset_type = "Effect"
        playable = host_note
        confidence = "high" if audio_score >= 3 else "medium"
        if host_note:
            evidence.append("audio-processing patch also accepts performance-note/trigger input")
    elif host_note:
        playable = True
        if autonomous_score >= 4:
            preset_type = "Hybrid"
            self_running = True
            confidence = "medium" if note_score < 4 else "high"
        else:
            preset_type = "Playable"
            if normalized_hint and main_audio:
                confidence = "high"
            else:
                confidence = "high" if note_score >= 4 else "medium"
    else:
        has_audio_role = bool(voice_names) or main_audio
        if autonomous_score >= 2 and has_audio_role:
            preset_type = "Self-running"
            self_running = True
            confidence = "high" if autonomous_score >= 5 and main_audio else "medium"
        elif autonomous_score >= 2 and not has_audio_role:
            preset_type = "Utility"
            confidence = "medium"
        elif transport and not has_audio_role:
            preset_type = "Utility"
            confidence = "low"
        elif normalized_hint:
            preset_type = "Playable"
            playable = True
            confidence = "medium"

    # User-verified provenance prior for the Rolf collections.
    # Folder provenance is weaker than topology and is consulted only after
    # the normal classifier is still Ambiguous.
    is_rolf_collection = any(
        re.match(r"(?i)^rolf(?:\s|$)", part) is not None
        for part in path.parts
    )
    if preset_type == "Ambiguous" and is_rolf_collection:
        evidence.append(
            "provenance prior: Rolf collection is predominantly self-running"
        )
        has_audio_role = bool(voice_names) or main_audio
        if has_audio_role:
            preset_type = "Self-running"
            self_running = True
            confidence = "medium"
        elif autonomous_names:
            preset_type = "Utility"
            confidence = "medium"

    if preset_type == "Ambiguous" and note_score == 1:
        evidence.append("host-note evidence too weak to force Playable")
    if preset_type == "Ambiguous" and autonomous_score:
        evidence.append("autonomous module names present but topology is insufficient")

    input_parts = []
    if midi_weak: input_parts.append("MIDI")
    if pitch_weak or gate_weak: input_parts.append("CV/Gate")
    if trig_strong: input_parts.append("Trigger")
    if audio_weak: input_parts.append("Audio")
    if transport: input_parts.append("Transport")
    input_type = "+".join(dict.fromkeys(input_parts)) if input_parts else "None detected"

    result = BehaviorAnalysis(
        preset_type=preset_type, confidence=confidence, playable=playable,
        self_running=self_running, host_note_input=host_note,
        host_trigger_input=trig_strong, host_audio_input=host_audio,
        host_transport_sync=transport, main_audio_output=main_audio,
        normalized_playable_hint=normalized_hint, note_input_score=note_score,
        autonomous_score=autonomous_score, audio_input_score=audio_score,
        main_output_score=main_score, input_type=input_type,
        evidence="; ".join(evidence),
        autonomous_modules="; ".join(dict.fromkeys(autonomous_names)),
        voice_modules="; ".join(dict.fromkeys(voice_names)),
    )
    diagnostics.append(
        f"TYPE: {path.name} | {result.preset_type} | {result.confidence} | "
        f"note={note_score} audio={audio_score} auto={autonomous_score} main={main_score} | "
        f"{result.evidence}"
    )
    return result

def write_behavior_csvs(out_dir: Path, preset_root: Path, behavior_by_preset: dict[Path, BehaviorAnalysis]) -> tuple[Path, Path]:
    types_path = out_dir / "preset_types.csv"
    probe_path = out_dir / "behavior_probe.csv"
    fields = [
        "preset", "preset_type", "confidence", "playable", "self_running",
        "input_type", "host_note_input", "host_trigger_input", "host_audio_input", "host_transport_sync",
        "main_audio_output", "normalized_playable_hint", "note_input_score",
        "autonomous_score", "audio_input_score", "main_output_score",
        "autonomous_modules", "voice_modules", "evidence",
    ]
    with types_path.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for path, b in sorted(behavior_by_preset.items(), key=lambda kv: str(kv[0]).lower()):
            row = asdict(b)
            row["preset"] = str(path.relative_to(preset_root))
            w.writerow({k: row.get(k, "") for k in fields})

    with probe_path.open("w", newline="", encoding="utf-8-sig") as f:
        probe_fields = [
            "preset", "preset_type", "confidence", "note_input_score",
            "audio_input_score", "autonomous_score", "main_output_score",
            "input_type", "host_note_input", "host_trigger_input",
            "host_audio_input", "host_transport_sync",
            "normalized_playable_hint", "autonomous_modules",
            "voice_modules", "evidence",
        ]
        w = csv.DictWriter(f, fieldnames=probe_fields)
        w.writeheader()
        confidence_order = {"low": 0, "medium": 1, "high": 2}
        rows = sorted(
            behavior_by_preset.items(),
            key=lambda kv: (confidence_order.get(kv[1].confidence, 9), kv[1].preset_type, str(kv[0]).lower()),
        )
        for path, b in rows:
            w.writerow({
                "preset": str(path.relative_to(preset_root)),
                "preset_type": b.preset_type,
                "confidence": b.confidence,
                "note_input_score": b.note_input_score,
                "audio_input_score": b.audio_input_score,
                "autonomous_score": b.autonomous_score,
                "main_output_score": b.main_output_score,
                "input_type": b.input_type,
                "host_note_input": b.host_note_input,
                "host_trigger_input": b.host_trigger_input,
                "host_audio_input": b.host_audio_input,
                "host_transport_sync": b.host_transport_sync,
                "normalized_playable_hint": b.normalized_playable_hint,
                "autonomous_modules": b.autonomous_modules,
                "voice_modules": b.voice_modules,
                "evidence": b.evidence,
            })
    return types_path, probe_path

def behavior_html(preset_root: Path, behavior_by_preset: dict[Path, BehaviorAnalysis]) -> str:
    groups = defaultdict(list)
    for path, b in behavior_by_preset.items():
        groups[b.preset_type].append((path, b))
    order = ["Playable", "Self-running", "Hybrid", "Effect", "Utility", "Ambiguous"]
    rows = []
    details = []
    for kind in order:
        items = sorted(groups.get(kind, []), key=lambda x: str(x[0]).lower())
        if not items:
            continue
        hi = sum(b.confidence == "high" for _, b in items)
        med = sum(b.confidence == "medium" for _, b in items)
        low = sum(b.confidence == "low" for _, b in items)
        rows.append(
            f"<tr><td><b>{html.escape(kind)}</b></td><td>{len(items)}</td>"
            f"<td>{hi}</td><td>{med}</td><td>{low}</td></tr>"
        )
        lis = []
        for path, b in items:
            rel = html.escape(str(path.relative_to(preset_root)))
            ev = html.escape(b.evidence or "No strong evidence captured")
            lis.append(
                f"<li><b>{rel}</b> — {html.escape(b.confidence)}; "
                f"input: {html.escape(b.input_type)}<br><small>{ev}</small></li>"
            )
        details.append(
            f"<details><summary><b>{html.escape(kind)}</b> — {len(items)} preset(s)</summary>"
            f"<ul>{''.join(lis)}</ul></details>"
        )
    return f'''\n<h2>Preset behavior classification <small>(experimental)</small></h2>\n<p>Behavior classification uses serialized I/O-panel cable/jack evidence first, then conservative module-role heuristics.\n<b>Ambiguous is intentional</b>: normalized/invisible connections and third-party module internals can make topology impossible to prove from a preset alone.</p>\n<table>\n<thead><tr><th>Type</th><th>Count</th><th>High confidence</th><th>Medium</th><th>Low</th></tr></thead>\n<tbody>{''.join(rows)}</tbody>\n</table>\n{''.join(details)}\n'''



def choose_real_dependencies(
    per_preset: dict[Path, list[Dependency]],
    installed: set[str],
    diagnostics: list[str],
) -> dict[Path, list[Dependency]]:
    """
    v0.2 dependencies already come directly from Voltage's module-type fields.
    Keep them all, merely deduplicating repeated module identities inside a preset.
    """
    result = {}
    for path, deps in per_preset.items():
        seen = set()
        kept = []
        for d in deps:
            key = normalize_classpath(d.module_type)
            if key in seen:
                continue
            seen.add(key)
            kept.append(d)
        result[path] = kept
    return result


def relocate_missing_presets(
    out_dir: Path,
    preset_root: Path,
    per_preset: dict[Path, list[Dependency]],
    mode: Optional[str],
    destination_root: Optional[Path],
    apply_changes: bool,
) -> tuple[Optional[Path], dict]:
    if not mode:
        return None, {"enabled": False}

    dest_root = (destination_root or preset_root.with_name(preset_root.name + "2")).expanduser().resolve()
    if dest_root == preset_root or preset_root in dest_root.parents:
        raise ValueError("Destination root must be outside the scanned preset root (a sibling such as Presets2 is recommended).")

    actions = []
    for path in sorted(per_preset, key=lambda p: str(p).lower()):
        missing = sorted({d.package_id for d in per_preset[path] if not d.installed})
        if not missing:
            continue
        rel = path.relative_to(preset_root)
        dest = dest_root / rel
        status = f"would_{mode}"
        error = ""
        if apply_changes:
            try:
                if dest.exists():
                    status = "collision_skipped"
                else:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    if mode == "copy":
                        shutil.copy2(path, dest)
                    else:
                        shutil.move(str(path), str(dest))
                    status = "copied" if mode == "copy" else "moved"
            except Exception as exc:
                status = "error"
                error = f"{type(exc).__name__}: {exc}"
        actions.append({
            "relative_path": str(rel),
            "source": str(path),
            "destination": str(dest),
            "mode": mode,
            "applied": bool(apply_changes),
            "status": status,
            "missing_package_ids": missing,
            "error": error,
        })

    manifest = out_dir / "relocation_manifest.csv"
    with manifest.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["relative_path", "source", "destination", "mode", "applied", "status", "missing_package_ids", "error"])
        for a in actions:
            w.writerow([a["relative_path"], a["source"], a["destination"], a["mode"], "yes" if a["applied"] else "NO", a["status"], ";".join(a["missing_package_ids"]), a["error"]])

    return manifest, {
        "enabled": True,
        "mode": mode,
        "destination_root": str(dest_root),
        "applied": bool(apply_changes),
        "action_count": len(actions),
        "actions": actions,
    }


def package_is_cosmetic_unavailable(package_id: str) -> bool:
    """The witnessed decorative blank-panel exception used by the local auditor."""
    return package_id.startswith(("jackoats.", "jackoatsendeavours.")) and ".blankpanel.module" in package_id


def summarize_missing(per_preset, per_cabinet):
    counts = defaultdict(Counter)
    hints = defaultdict(Counter)
    for field, assets in (("presets_affected", per_preset), ("cabinets_affected", per_cabinet)):
        for dependencies in assets.values():
            seen = set()
            for dep in dependencies:
                if dep.installed or dep.package_id in seen:
                    continue
                seen.add(dep.package_id)
                counts[dep.package_id][field] += 1
                if dep.display_hint:
                    hints[dep.package_id][dep.display_hint] += 1
    result = {}
    for pkg, usage in sorted(counts.items()):
        hint = hints[pkg].most_common(1)
        result[pkg] = {"package_id": pkg, "module_name": hint[0][0] if hint else humanize_tail(pkg),
                       "presets_affected": usage["presets_affected"], "cabinets_affected": usage["cabinets_affected"],
                       "total_assets_affected": sum(usage.values())}
    return result


def write_dependency_table(path, root, kind, assets):
    with path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.writer(file)
        writer.writerow([kind, "relative_path", "module_type", "package_id", "module_name_hint", "installed", "confidence"])
        for asset, deps in sorted(assets.items(), key=lambda item: str(item[0]).casefold()):
            for dep in deps:
                writer.writerow([asset.name, str(asset.relative_to(root)), dep.module_type, dep.package_id, dep.display_hint,
                                 "yes" if dep.installed else "NO", dep.confidence])
    return path


def write_missing_table(path, missing, *, cabinet_only=False):
    fields = ["cabinets_affected"] if cabinet_only else ["presets_affected", "cabinets_affected", "total_assets_affected"]
    with path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, ["package_id", "module_name", *fields], extrasaction="ignore")
        writer.writeheader()
        writer.writerows(missing.values())
    return path


OFFLINE_TABLE_SCRIPT = r"""
const table = document.querySelector("table[data-sortable]");
if (table) {
  const headers = Array.from(table.tHead.rows[0].cells);
  headers.forEach((head, index) => {
    head.querySelector("button").addEventListener("click", () => {
      const asc = head.getAttribute("aria-sort") !== "ascending";
      headers.forEach(h => h.removeAttribute("aria-sort"));
      head.setAttribute("aria-sort", asc ? "ascending" : "descending");
      const body = table.tBodies[0];
      const rows = Array.from(body.rows);
      const value = row => (row.cells[index]?.textContent || "").trim();
      rows.sort((a, b) => {
        const first = value(a), second = value(b);
        const order = head.dataset.type === "number" ? Number(first) - Number(second)
          : first.localeCompare(second, undefined, {numeric: true, sensitivity: "base"});
        return asc ? order : -order;
      });
      rows.forEach(row => body.appendChild(row));
    });
  });
}
"""
OFFLINE_TABLE_CSS = """
body {font:1rem/1.45 system-ui, "Segoe UI", sans-serif}
table {border-collapse:collapse; width:100%}
th,td {padding:7px 9px; text-align:left; border:1px solid var(--vm-border); overflow-wrap:anywhere}
th button {font:inherit; color:inherit; background:transparent; padding:0; border:0; cursor:pointer; text-align:left}
th button::after {content:' ↕'}
th[aria-sort="ascending"] button::after {content:' ↑'}
th[aria-sort="descending"] button::after {content:' ↓'}
th button:focus-visible {outline:2px solid currentColor; outline-offset:3px}
"""


def local_missing_html(missing, show_presets, show_cabinets):
    columns = [("package_id", "Package ID"), ("module_name", "Module name hint")]
    if show_presets:
        columns.append(("presets_affected", "Presets affected"))
    if show_cabinets:
        columns.append(("cabinets_affected", "Cabinets affected"))
    if show_presets and show_cabinets:
        columns.append(("total_assets_affected", "Total assets"))
    headers = []
    for field, label in columns:
        kind = "number" if field.endswith("_affected") else "text"
        headers.append(f'<th scope="col" data-type="{kind}"><button type="button">{label}</button></th>')
    rows = []
    for row in sorted(missing.values(), key=lambda item: (-item["total_assets_affected"], item["package_id"])):
        cells = []
        for field, _ in columns:
            value = html.escape(str(row[field]))
            cells.append(f"<td><code>{value}</code></td>" if field == "package_id" else f"<td>{value}</td>")
        rows.append("<tr>" + "".join(cells) + "</tr>")
    if not rows:
        rows.append(f'<tr><td colspan="{len(columns)}">No missing modules detected.</td></tr>')
    return '<table data-sortable><thead><tr>' + "".join(headers) + "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>"


def write_local_html(out_dir, root, per_preset, per_cabinet, parse_status, missing, *, cabinet_only=False,
                     behavior_section="", has_topology=False, has_state=False, example=False):
    title = "Voltage Modular Cabinet Audit" if cabinet_only else "Voltage Modular Preset Audit"
    if example:
        title += " — synthetic example"
    kinds = [("Cabinets", per_cabinet)] if cabinet_only else [("Presets", per_preset), ("Cabinets", per_cabinet)]
    total = sum(len(assets) for _, assets in kinds)
    complete = incomplete = unverified = cosmetic_only = 0
    sections = []
    for kind, assets in kinds:
        names, gaps, issues, exceptions, system_only = [], [], [], [], []
        for path, deps in sorted(assets.items(), key=lambda item: str(item[0]).casefold()):
            name = html.escape(str(path.relative_to(root)))
            status = parse_status[path]
            if not is_verified_parse(status):
                unverified += 1
                issues.append(f"<li>{name} — {html.escape(status)}</li>")
                continue
            if status == "ok-system-only":
                system_only.append(f"<li>{name}</li>")
            functional, reasons = functional_classification(deps)
            if functional == "strictly-complete":
                complete += 1
                names.append(f"<li>{name}</li>")
                continue
            incomplete += 1
            if functional == "functionally-complete":
                cosmetic_only += 1
                exceptions.append(f"<li>{name} — {html.escape(', '.join(reasons))}</li>")
            dep_rows = [f"<li>{html.escape(d.display_hint)} · <code>{html.escape(d.package_id)}</code>"
                        f" · <code>{html.escape(d.module_type)}</code></li>" for d in deps if not d.installed]
            gaps.append(f"<details><summary>{name} — {len(dep_rows)} missing</summary><ul>"
                        + "".join(dep_rows) + "</ul></details>")
        if issues:
            sections.append(f"<h2>Unverified {kind.lower()}</h2><p>Identity extraction was inconclusive.</p><ul>" + "".join(issues) + "</ul>")
        if gaps:
            sections.append(f"<h2>{kind} with locally missing modules</h2>" + "".join(gaps))
        if names:
            sections.append(f"<h2>Complete {kind.lower()}</h2><ul>" + "".join(names) + "</ul>")
        if system_only:
            sections.append("<h2>Recognized system-only presets</h2><ul>" + "".join(system_only) + "</ul>")
        if exceptions:
            sections.append(f"<h2>Cosmetic exceptions for {kind.lower()}</h2><ul>" + "".join(exceptions) + "</ul>")

    summary = f"{len(per_cabinet)} cabinets" if cabinet_only else f"{len(per_preset)} presets · {len(per_cabinet)} cabinets"
    summary += (f" · {complete} complete · {incomplete} with missing dependencies · {unverified} unverified.<br>"
                f"Functionally complete, including cosmetic exceptions: {complete + cosmetic_only} of {total}.")
    links = []
    if has_state:
        links.append('<a href="state_report.html">Inspect saved state and mappings</a>')
    if has_topology:
        links.append('<a href="topology_report.html">Explore saved topology</a>')
    if cabinet_only:
        links.append('<a href="report.html">Open the main audit</a>')
    elif per_cabinet:
        links.append('<a href="cabinet_report.html">Open the cabinet audit</a>')
    if not cabinet_only and not example and (out_dir / "modpreset_targets.csv").is_file():
        links.append('<a href="modpreset_targets.csv">Module-preset targets and confidence (CSV)</a>')
    nav = "<p>" + " · ".join(links) + "</p>" if links else ""
    table = local_missing_html(missing, not cabinet_only and (bool(per_preset) or not per_cabinet), bool(per_cabinet))
    intro = "<p>Fictional filenames and module identities illustrate the report.</p>" if example else ""
    path = out_dir / ("cabinet_report.html" if cabinet_only else "report.html")
    document = (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
                f'<title>{title}</title><style>{REPORT_UI_CSS}\n{OFFLINE_TABLE_CSS}</style></head><body>'
                f'<h1>{title}</h1><p>{summary}</p>{intro}{nav}<h2>Modules not installed locally (ownership unknown)</h2>'
                '<p>Select a column heading to sort. Each count is the number of distinct files that use the module.</p>'
                f'{table}{behavior_section}{"".join(sections)}<script>{OFFLINE_TABLE_SCRIPT}</script><script>{REPORT_UI_JS}</script></body></html>')
    path.write_text(document, encoding="utf-8")
    return path


def write_cabinet_summary(out_dir, scan_root, per_cabinet, module_instances, parse_status):
    summary = out_dir / "cabinet_summary.csv"
    with summary.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["cabinet", "relative_path", "module_count", "missing_count", "status", "functional_status", "unique_module_type_count", "instance_count_method", "parse_status"])
        for path in sorted(per_cabinet, key=lambda p: str(p).lower()):
            deps = per_cabinet[path]
            missing = sum(not d.installed for d in deps)
            cosmetic_only = missing > 0 and all(
                d.installed or package_is_cosmetic_unavailable(d.package_id)
                for d in deps
            )
            valid = is_verified_parse(parse_status.get(path, "ok"))
            instance_count = module_instances.get(path)
            w.writerow([
                path.name, str(path.relative_to(scan_root)),
                instance_count if instance_count is not None else "", missing,
                ("Unverified" if not valid else ("Complete" if missing == 0 else "Incomplete")),
                ("Unverified" if not valid else ("Functionally complete" if (missing == 0 or cosmetic_only) else "Functionally incomplete")),
                len(deps), "serialized-module-markers" if instance_count is not None else "unknown",
                parse_status.get(path, "ok"),
            ])
    return summary


SCAN_CACHE_SCHEMA = 2
CLASS_PATH_EXTRACTOR_REV = "v0.6.5-classpaths-2"
BEHAVIOR_EXTRACTOR_REV = "v0.6.5-behavior-2"
INSTANCE_EXTRACTOR_REV = "v0.6.6-instance-markers-1"


class ScanCache:
    def __init__(self, out_dir: Path, root: Path, enabled: bool = True):
        self.path = out_dir / "scan_cache.json"
        self.root = root
        self.enabled = enabled
        self.entries: dict[str, dict] = {}
        self.visited: set[str] = set()
        self.hits = Counter()
        self.misses = Counter()
        self.digest_stats = Counter()
        # Per-run only. ctime helps detect content changes that preserve mtime.
        # A new ScanCache object always rehashes even if size/mtime match.
        self._digest_memo: dict[str, tuple[tuple[int, ...], str]] = {}
        if enabled and self.path.is_file():
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if raw.get("schema") == SCAN_CACHE_SCHEMA and isinstance(raw.get("entries"), dict):
                    self.entries = raw["entries"]
            except (OSError, ValueError, TypeError):
                pass

    def _key_and_stamp(self, path: Path) -> tuple[str, dict]:
        name = path.relative_to(self.root).as_posix()
        st = path.stat()
        signature = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        prior = self._digest_memo.get(name)
        if prior is not None and prior[0] == signature:
            self.digest_stats['reuses'] += 1
            hex_digest = prior[1]
        else:
            # Content hashes catch preserved-timestamp/size replacement between
            # audits. The digest is streamed, not accumulated in RAM.
            digest = hashlib.blake2b(digest_size=16)
            with path.open('rb') as stream:
                for block in iter(lambda: stream.read(4 * 1024 * 1024), b''):
                    digest.update(block)
            hex_digest = digest.hexdigest()
            self._digest_memo[name] = (signature, hex_digest)
            self.digest_stats['calculations'] += 1
            self.digest_stats['bytes_hashed'] += st.st_size
        return name, {"size": st.st_size, "mtime_ns": st.st_mtime_ns,
                      "blake2b128": hex_digest}

    def _entry(self, path: Path) -> tuple[str, dict, dict]:
        name, stamp = self._key_and_stamp(path)
        self.visited.add(name)
        cached = self.entries.get(name)
        if not isinstance(cached, dict) or any(cached.get(k) != v for k,v in stamp.items()):
            cached = dict(stamp)
            self.entries[name] = cached
        return name, stamp, cached

    def get_classpaths(self, path: Path) -> Optional[list[str]]:
        if not self.enabled:
            return None
        _, _, entry = self._entry(path)
        cps = entry.get("classpaths")
        if entry.get("classpath_revision") == CLASS_PATH_EXTRACTOR_REV and isinstance(cps, list) and all(isinstance(v, str) and looks_like_module_classpath(v) for v in cps):
            self.hits["dependencies"] += 1
            return cps
        self.misses["dependencies"] += 1
        return None

    def put_classpaths(self, path: Path, cps: list[str]) -> None:
        if not self.enabled:
            return
        _, _, entry = self._entry(path)
        entry["classpath_revision"] = CLASS_PATH_EXTRACTOR_REV
        entry["classpaths"] = sorted(set(cps), key=str.lower)

    def get_instance_count(self, path: Path) -> tuple[bool, Optional[int]]:
        """Cache counted module markers; None is a valid 'unrecoverable' result."""
        if not self.enabled:
            return False, None
        _, _, entry = self._entry(path)
        if (entry.get('instance_revision') == INSTANCE_EXTRACTOR_REV
                and ('instance_count' in entry)
                and (entry['instance_count'] is None or
                     (type(entry['instance_count']) is int and entry['instance_count'] >= 0))):
            self.hits['instances'] += 1
            return True, entry['instance_count']
        self.misses['instances'] += 1
        return False, None

    def put_instance_count(self, path: Path, count: Optional[int]) -> None:
        if not self.enabled:
            return
        _, _, entry = self._entry(path)
        entry['instance_revision'] = INSTANCE_EXTRACTOR_REV
        entry['instance_count'] = count

    def get_behavior(self, path: Path, deps: list[Dependency]) -> Optional[BehaviorAnalysis]:
        if not self.enabled:
            return None
        _, _, entry = self._entry(path)
        record = entry.get("behavior")
        dep_types = [d.module_type for d in deps]
        if (isinstance(record, dict) and record.get("revision") == BEHAVIOR_EXTRACTOR_REV and
                record.get("module_types") == dep_types and isinstance(record.get("value"), dict)):
            try:
                value = BehaviorAnalysis(**record["value"])
                self.hits["behavior"] += 1
                return value
            except TypeError:
                pass
        self.misses["behavior"] += 1
        return None

    def put_behavior(self, path: Path, deps: list[Dependency], result: BehaviorAnalysis) -> None:
        if not self.enabled:
            return
        _, _, entry = self._entry(path)
        entry["behavior"] = {
            "revision": BEHAVIOR_EXTRACTOR_REV,
            "module_types": [d.module_type for d in deps],
            "value": asdict(result),
        }

    def write(self) -> None:
        if not self.enabled:
            return
        # Drop entries for removed/moved assets instead of growing forever.
        compact = {k: self.entries[k] for k in sorted(self.visited) if k in self.entries}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        pending = self.path.with_name("scan_cache.tmp")
        pending.write_text(json.dumps({"schema": SCAN_CACHE_SCHEMA, "entries": compact}, ensure_ascii=False), encoding="utf-8")
        os.replace(pending, self.path)


def functional_classification(deps: list[Dependency]) -> tuple[str, list[str]]:
    """Conservative: only independently confirmed cosmetic dependencies are excused."""
    missing = sorted({d.package_id for d in deps if not d.installed})
    if not missing:
        return "strictly-complete", []
    cosmetics = [pkg for pkg in missing if package_is_cosmetic_unavailable(pkg)]
    if len(cosmetics) == len(missing):
        return "functionally-complete", [
            f"Decorative blank panel does not affect patch audio/control: {pkg}" for pkg in cosmetics
        ]
    return "incomplete", [f"Missing functional/unknown dependency: {pkg}" for pkg in missing if pkg not in cosmetics]


def functional_exception_records(preset_root: Path, per_preset: dict, per_cabinet: dict) -> list[dict]:
    records = []
    for kind, assets in (("preset", per_preset), ("cabinet", per_cabinet)):
        for path, deps in assets.items():
            status, reasons = functional_classification(deps)
            if status == "functionally-complete":
                records.append({"kind": kind, "relative_path": path.relative_to(preset_root).as_posix(), "reasons": reasons})
    return sorted(records, key=lambda x: (x["kind"], x["relative_path"].lower()))


def write_functional_exceptions_csv(out_dir: Path, exceptions: list[dict]) -> Path:
    target = out_dir / "functional_exceptions.csv"
    with target.open("w", encoding="utf-8-sig", newline="") as fh:
        wr = csv.writer(fh)
        wr.writerow(["asset_type", "relative_path", "classification", "reason"])
        for item in exceptions:
            for reason in item["reasons"]:
                wr.writerow([item["kind"], item["relative_path"], "functionally-complete", reason])
    return target

def prepare_output_directory(out_dir: Path) -> None:
    """Check all report and cache paths before writing or pruning any output."""
    out_dir.mkdir(parents=True, exist_ok=True)
    marker = out_dir / ".vm-offline-audit"
    signature = b"Voltage Modular Preset Auditor Offline"
    caches = {"scan_cache.json", "scan_cache.tmp"}
    for db in ("state_cache.sqlite3", "topology_cache.sqlite3"):
        caches.update(db + suffix for suffix in ("", "-journal", "-wal", "-shm"))

    recognized = False
    for name in [marker.name, *sorted(REPORT_FILES | caches)]:
        path = out_dir / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
            raise ValueError(f"Unsafe or linked output file: {path}")
        if path == marker:
            with marker.open("rb") as stream:
                recognized = stream.read(len(signature) + 3) in (signature + b"\n", signature + b"\r\n")
            if not recognized:
                raise ValueError(f"Unrecognized offline audit marker: {marker}")
        elif not recognized:
            raise ValueError(f"An unrelated file could be overwritten: {path}")

    if not recognized:
        with marker.open("x", encoding="utf-8") as stream:
            stream.write(signature.decode("ascii") + "\n")


def main() -> int:
    ap = argparse.ArgumentParser(
        description=f"Voltage Modular Preset Dependency Auditor v{VERSION} Offline"
    )
    ap.add_argument(
        "--version",
        action="version",
        version=f"Voltage Modular Preset Dependency Auditor v{VERSION} Offline",
    )
    ap.add_argument("preset_folder", type=Path, help="Folder containing Voltage Modular .voltagepreset, .modpreset and/or .cabinet files")
    ap.add_argument(
        "--voltage-root",
        type=Path,
        default=default_voltage_root(),
        help=r"Voltage data folder (default: %%APPDATA%%\Voltage on Windows)",
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output folder (default: <preset_folder>\\_VM_Audit_Offline)",
    )
    ap.add_argument(
        "--no-topology", action="store_true",
        help="Skip experimental structural topology export (dependency audit unchanged)",
    )
    ap.add_argument(
        "--topology-max-mb", type=int, default=24,
        help="Per-asset maximum for structural decoding, in MiB (default: 24)",
    )
    ap.add_argument(
        "--no-state", action="store_true",
        help="Skip experimental saved state and mapping inventory",
    )
    ap.add_argument(
        "--state-detail-csv", action="store_true",
        help="Also write the large controls CSV and raw nested CSV fields (full evidence is always in state.json.gz)",
    )
    ap.add_argument(
        "--state-max-mb", type=int, default=24,
        help="Per-asset maximum for saved state decoding, in MiB (default: 24)",
    )
    ap.add_argument(
        "--no-scan-cache",
        action="store_true",
        help="Rescan every file and disable writing scan_cache.json (use for cache verification)",
    )
    ap.add_argument(
        "--trace-presets",
        action="store_true",
        help="Print each file path BEFORE reading it to locate stalls (noisy on large libraries)",
    )
    ap.add_argument(
        "--slow-threshold",
        type=float,
        default=1.5,
        help="Print a warning when one file scan exceeds this many seconds (default: 1.5)",
    )
    ap.add_argument(
        "--full-behavior-scan", action="store_true",
        help="Use original full-stream classifier on large files; slower but useful for parity comparisons",
    )
    ap.add_argument(
        "--no-classify",
        action="store_true",
        help="Skip experimental preset behavior classification",
    )
    reloc = ap.add_mutually_exclusive_group()
    reloc.add_argument(
        "--copy-missing",
        action="store_true",
        help="Prepare/copy incomplete presets to a parallel tree (dry-run unless --apply-relocation)",
    )
    reloc.add_argument(
        "--move-missing",
        action="store_true",
        help="Prepare/move incomplete presets to a parallel tree (dry-run unless --apply-relocation)",
    )
    ap.add_argument(
        "--destination-root",
        type=Path,
        default=None,
        help="Parallel tree root for --copy-missing/--move-missing (default: sibling <preset_folder>2)",
    )
    ap.add_argument(
        "--apply-relocation",
        action="store_true",
        help="Actually perform copy/move actions; without this flag relocation is a dry run",
    )
    args = ap.parse_args()

    if args.apply_relocation and not (args.copy_missing or args.move_missing):
        ap.error("--apply-relocation requires --copy-missing or --move-missing")
    if args.destination_root and not (args.copy_missing or args.move_missing):
        ap.error("--destination-root requires --copy-missing or --move-missing")
    if args.topology_max_mb < 1 or args.topology_max_mb > 256:
        ap.error("--topology-max-mb must be between 1 and 256 MiB")
    if args.state_max_mb < 1 or args.state_max_mb > 256:
        ap.error("--state-max-mb must be between 1 and 256 MiB")
    if args.slow_threshold < 0:
        ap.error("--slow-threshold must be non-negative")

    print(f"Voltage Modular Preset Dependency Auditor v{VERSION} Offline")
    print()

    preset_root = args.preset_folder.expanduser().resolve()
    voltage_root = args.voltage_root.expanduser().resolve()
    out_dir = (args.out or (preset_root / "_VM_Audit_Offline")).expanduser().resolve()
    if not preset_root.is_dir():
        eprint(f"Preset folder does not exist or is not a directory: {preset_root}")
        return 2
    if out_dir == preset_root or out_dir in preset_root.parents:
        ap.error("Choose an output directory separate from or inside the preset folder")

    diagnostics = [
        f"Voltage Modular Preset Dependency Auditor {VERSION} Offline",
        f"Python: {sys.version}",
        f"Preset root: {preset_root}",
        f"Output dir:  {out_dir}",
        "",
    ]

    voltage_candidates = [
        p for p in preset_root.rglob("*.voltagepreset")
        if p.is_file() and out_dir not in p.parents
    ]
    cabinet_candidates = [
        p for p in preset_root.rglob("*.cabinet")
        if p.is_file() and out_dir not in p.parents
    ]
    modpreset_candidates = [
        p for p in preset_root.rglob("*.modpreset")
        if p.is_file() and out_dir not in p.parents
    ]
    all_candidates = voltage_candidates + cabinet_candidates + modpreset_candidates
    ignored_metadata = [
        p for p in all_candidates
        if is_preset_metadata_artifact(p, preset_root)
    ]
    presets = sorted((p for p in voltage_candidates if not is_preset_metadata_artifact(p, preset_root)), key=lambda p: p.relative_to(preset_root).as_posix().casefold())
    cabinets = sorted((p for p in cabinet_candidates if not is_preset_metadata_artifact(p, preset_root)), key=lambda p: p.relative_to(preset_root).as_posix().casefold())
    modpresets = sorted((p for p in modpreset_candidates if not is_preset_metadata_artifact(p, preset_root)), key=lambda p: p.relative_to(preset_root).as_posix().casefold())

    diagnostics.append(f"Voltage preset candidates found: {len(voltage_candidates)}")
    diagnostics.append(f"Cabinet candidates found: {len(cabinet_candidates)}")
    diagnostics.append(f"Module-preset candidates found: {len(modpreset_candidates)}")
    diagnostics.append(f"Ignored macOS metadata artifacts: {len(ignored_metadata)}")
    diagnostics.append(f"Voltage preset files found: {len(presets)}")
    diagnostics.append(f"Cabinet files found: {len(cabinets)}")
    diagnostics.append(f"Module-preset files found: {len(modpresets)}")
    print(
        f"Found {len(presets)} .voltagepreset, {len(modpresets)} .modpreset, "
        f"and {len(cabinets)} .cabinet files."
    )
    if ignored_metadata:
        print(f"Ignored {len(ignored_metadata)} macOS AppleDouble/resource-fork artifacts.")

    if not (presets or cabinets or modpresets):
        eprint("No .voltagepreset, .modpreset or .cabinet files found.")
        return 3

    try:
        prepare_output_directory(out_dir)
    except (OSError, ValueError) as exc:
        eprint(f"{exc}. Choose a new output folder with --out.")
        return 2
    if args.no_state or not (presets or cabinets):
        for old in ALL_STATE_OUTPUTS:
            (out_dir / old).unlink(missing_ok=True)
    if args.no_topology or not (presets or cabinets):
        for old in ("topology_report.html", "topology_summary.csv", "topology_modules.csv",
                    "topology_cables.csv", "topology_buses.csv", "topology_bus_endpoints.csv",
                    "topology_issues.csv", "topology_unresolved_endpoints.csv", "topology.json"):
            (out_dir / old).unlink(missing_ok=True)
    # Remove optional reports from a previous audit run when no longer generated.
    for old_name in ('preset_types.csv', 'behavior_probe.csv',
                     'cabinet_report.html', 'cabinet_summary.csv',
                     'cabinet_dependencies.csv', 'missing_cabinet_modules.csv',
                     'modpreset_targets.csv'):
        (out_dir / old_name).unlink(missing_ok=True)

    scan_cache = ScanCache(out_dir, preset_root, enabled=not args.no_scan_cache)
    timing_file = (out_dir / "scan_timing.csv").open("w", encoding="utf-8-sig", newline="")
    timing_csv = csv.writer(timing_file)
    timing_csv.writerow(["stage", "index", "relative_path", "file_bytes", "seconds", "cache_hit", "module_types"])
    slowest: list[tuple[float, str, str]] = []

    def log_scan_time(stage: str, n: int, path: Path, elapsed: float, hit: bool, count: int = 0):
        rel = path.relative_to(preset_root).as_posix()
        try:
            size = path.stat().st_size
        except OSError:
            size = -1
        timing_csv.writerow([stage, n, rel, size, f"{elapsed:.6f}", int(hit), count])
        if n % 20 == 0:
            timing_file.flush()
        slowest.append((elapsed, stage, rel))
        if elapsed >= args.slow_threshold:
            print(f"  SLOW {stage} ({elapsed:.2f}s, {size} bytes): {rel}", flush=True)
            diagnostics.append(f"SLOW SCAN {stage}: {rel} | {elapsed:.3f}s | size={size} | cached={hit}")

    print("Scanning locally installed Voltage modules...")
    installed, installed_namespaces, installed_classpaths = scan_installed_modules(
        voltage_root, diagnostics
    )
    if not (voltage_root / "Modules").is_dir():
        eprint(f"No Modules folder found under {voltage_root}. Check --voltage-root before interpreting missing modules.")
    print(f"Found {len(installed)} installed *.module package IDs.")
    print(f"Built {len(installed_namespaces)} installed module namespaces.")

    print("Scanning preset dependencies...")
    parse_status: dict[Path, str] = {}
    per_preset = {}
    for n, path in enumerate(presets, 1):
        if args.trace_presets:
            print(f"  SCANNING {n}/{len(presets)}: {path.relative_to(preset_root)}", flush=True)
        t0 = time.perf_counter()
        cached = scan_cache.get_classpaths(path)
        recorded = []
        per_preset[path] = scan_preset(
            path, installed, installed_namespaces, installed_classpaths, diagnostics,
            cached_classpaths=cached, recorded_classpaths=recorded,
        )
        if cached is None and not any(x.startswith(f"ERROR reading preset {path}:") for x in diagnostics[-3:]):
            scan_cache.put_classpaths(path, recorded)
        parse_status[path] = classify_parse_state(path, per_preset[path])
        if parse_status[path] == 'ok-system-only':
            diagnostics.append(f'RECOGNIZED SYSTEM-ONLY PRESET: {path} | I/O Panel only, no external module dependencies')
        if not is_verified_parse(parse_status[path]):
            diagnostics.append(f"UNVERIFIED PRESET: {path} :: {parse_status[path]}")
        log_scan_time("dependencies", n, path, time.perf_counter() - t0, cached is not None, len(per_preset[path]))
        if n % 100 == 0 or n == len(presets):
            print(f"  {n}/{len(presets)}", flush=True)

    per_preset = choose_real_dependencies(per_preset, installed, diagnostics)

    per_cabinet: dict[Path, list[Dependency]] = {}
    cabinet_instance_counts: dict[Path, int] = {}
    if cabinets:
        print("Scanning cabinet dependencies...")
        for n, path in enumerate(cabinets, 1):
            if args.trace_presets:
                print(f"  SCANNING cabinet {n}/{len(cabinets)}: {path.relative_to(preset_root)}", flush=True)
            t0 = time.perf_counter()
            cached = scan_cache.get_classpaths(path)
            recorded = []
            per_cabinet[path] = scan_preset(
                path, installed, installed_namespaces, installed_classpaths, diagnostics,
                cached_classpaths=cached, recorded_classpaths=recorded,
            )
            if cached is None and not any(x.startswith(f"ERROR reading preset {path}:") for x in diagnostics[-3:]):
                scan_cache.put_classpaths(path, recorded)
            parse_status[path] = classify_parse_state(path, per_cabinet[path])
            have_instances, instances = scan_cache.get_instance_count(path)
            if not have_instances:
                instances = count_module_instances(path)
                scan_cache.put_instance_count(path, instances)
            if instances is not None:
                cabinet_instance_counts[path] = instances
            if not is_verified_parse(parse_status[path]):
                diagnostics.append(f"UNVERIFIED CABINET: {path} :: {parse_status[path]}")
            log_scan_time("cabinet", n, path, time.perf_counter() - t0, cached is not None, len(per_cabinet[path]))
            if n % 100 == 0 or n == len(cabinets):
                print(f"  {n}/{len(cabinets)}", flush=True)
        per_cabinet = choose_real_dependencies(per_cabinet, installed, diagnostics)

    # Cache serialized full-preset module records once, then use them as a
    # Rosetta stone for .modpreset target resolution.
    voltage_record_cache: dict[Path, list[dict]] = {}
    if modpresets and presets:
        print("Indexing .voltagepreset module-state records for .modpreset resolution...")
        for path in presets:
            try:
                voltage_record_cache[path] = voltage_module_records(path.read_bytes())
            except Exception as exc:
                diagnostics.append(f"MODULE RECORD ERROR: {path} :: {exc}")
                voltage_record_cache[path] = []

    modpreset_targets: dict[Path, ModPresetTarget] = {}
    if modpresets:
        print("Resolving .modpreset target modules...")
        by_dir: dict[Path, list[Path]] = defaultdict(list)
        for vp in presets:
            by_dir[vp.parent].append(vp)
        for n, path in enumerate(modpresets, 1):
            modpreset_targets[path] = resolve_modpreset_target(
                path,
                by_dir.get(path.parent, []),
                presets,
                voltage_record_cache,
                installed,
                installed_namespaces,
                installed_classpaths,
                diagnostics,
            )
            if n % 100 == 0 or n == len(modpresets):
                print(f"  {n}/{len(modpresets)}")

    behavior_by_preset: dict[Path, BehaviorAnalysis] = {}
    if not args.no_classify:
        print("Classifying preset behavior (experimental)...")
        for n, (path, deps) in enumerate(per_preset.items(), 1):
            if not is_verified_parse(parse_status.get(path, 'unrecognized-format')):
                behavior_by_preset[path] = BehaviorAnalysis(evidence='Classification skipped: unverified preset parse')
                continue
            if parse_status.get(path) == 'ok-system-only':
                behavior_by_preset[path] = BehaviorAnalysis(
                    preset_type='Utility', confidence='high',
                    host_transport_sync=True,
                    evidence='Recognized native I/O-panel-only preset; no third-party module instances')
                continue
            if args.trace_presets:
                print(f"  CLASSIFY {n}/{len(per_preset)}: {path.relative_to(preset_root)}", flush=True)
            t0 = time.perf_counter()
            cached_behavior = None if args.full_behavior_scan else scan_cache.get_behavior(path, deps)
            if cached_behavior is None:
                cached_behavior = analyze_preset_behavior(path, deps, diagnostics,
                                                          full_scan=args.full_behavior_scan)
                if (not args.full_behavior_scan and
                        not cached_behavior.evidence.startswith("Could not read preset for behavior scan:")):
                    scan_cache.put_behavior(path, deps, cached_behavior)
                hit = False
            else:
                hit = True
            behavior_by_preset[path] = cached_behavior
            log_scan_time("behavior", n, path, time.perf_counter() - t0, hit, len(deps))
            if n % 100 == 0 or n == len(per_preset):
                print(f"  {n}/{len(per_preset)}", flush=True)

    timing_file.flush()
    timing_file.close()
    scan_cache.write()
    diagnostics.append(
        f"Scan cache: dependencies={scan_cache.hits['dependencies']} hits / {scan_cache.misses['dependencies']} misses, "
        f"behavior={scan_cache.hits['behavior']} hits / {scan_cache.misses['behavior']} misses, "
        f"cabinet_instances={scan_cache.hits['instances']} hits / {scan_cache.misses['instances']} misses; "
        f"enabled={scan_cache.enabled}"
    )
    diagnostics.append(
        f"Hashing: {scan_cache.digest_stats['calculations']} files hashed, "
        f"{scan_cache.digest_stats['reuses']} in-run digest reuses, "
        f"{scan_cache.digest_stats['bytes_hashed']} bytes hashed"
    )
    diagnostics.append("Slowest scans (seconds | stage | relative path):")
    for seconds, stage, rel in sorted(slowest, key=lambda item: item[0], reverse=True)[:20]:
        diagnostics.append(f"  {seconds:.3f}s | {stage} | {rel}")
    print(
        f"Scan cache: {scan_cache.hits['dependencies']} dependency hits, "
        f"{scan_cache.hits['behavior']} behavior hits. Timing details: scan_timing.csv",
        flush=True,
    )

    missing = summarize_missing(per_preset, per_cabinet)
    dep_csv = write_dependency_table(out_dir / "preset_dependencies.csv", preset_root, "preset", per_preset)
    miss_csv = write_missing_table(out_dir / "missing_modules.csv", missing)
    cabinet_summary_csv = cabinet_dependencies_csv = missing_cabinet_modules_csv = None
    if per_cabinet:
        cabinet_missing = summarize_missing({}, per_cabinet)
        cabinet_summary_csv = write_cabinet_summary(out_dir, preset_root, per_cabinet, cabinet_instance_counts, parse_status)
        cabinet_dependencies_csv = write_dependency_table(out_dir / "cabinet_dependencies.csv", preset_root, "cabinet", per_cabinet)
        missing_cabinet_modules_csv = write_missing_table(out_dir / "missing_cabinet_modules.csv", cabinet_missing, cabinet_only=True)

    modpreset_targets_csv = None
    if modpreset_targets:
        modpreset_targets_csv = write_modpreset_csv(out_dir, preset_root, modpreset_targets)

    behavior_types_csv = behavior_probe_csv = None
    behavior_section = ""
    if behavior_by_preset:
        behavior_types_csv, behavior_probe_csv = write_behavior_csvs(out_dir, preset_root, behavior_by_preset)
        behavior_section = behavior_html(preset_root, behavior_by_preset)

    topology_result = None
    if not args.no_topology and (presets or cabinets):
        print("Decoding saved module/cable/bus topology (experimental)...", flush=True)
        topology_result = write_topology_reports(
            out_dir, preset_root, presets + cabinets,
            max_bytes=args.topology_max_mb * 1024 * 1024,
            scan_cache=scan_cache,
        )
        diagnostics.append("Topology inventory: " + json.dumps(topology_result))
        # Only add navigation links to the existing standalone HTML reports.

    state_result = None
    if not args.no_state and (presets or cabinets):
        print("Inspecting saved fields and witnessed mappings...", flush=True)
        state_result = write_state_reports(
            out_dir, preset_root, presets + cabinets,
            max_bytes=args.state_max_mb * 1024 * 1024,
            scan_cache=scan_cache, ui_css=REPORT_UI_CSS, ui_js=REPORT_UI_JS,
            detailed_csv=args.state_detail_csv,
        )
        diagnostics.append("Saved state inventory: " + json.dumps(state_result))

    html_report = write_local_html(out_dir, preset_root, per_preset, per_cabinet, parse_status, missing,
                                   behavior_section=behavior_section, has_topology=topology_result is not None, has_state=state_result is not None)
    cabinet_html_report = None
    if per_cabinet:
        cabinet_html_report = write_local_html(out_dir, preset_root, {}, per_cabinet, parse_status, cabinet_missing, cabinet_only=True,
                                              has_topology=topology_result is not None, has_state=state_result is not None)
    relocation_mode = "copy" if args.copy_missing else ("move" if args.move_missing else None)
    try:
        relocation_manifest, relocation_report = relocate_missing_presets(
            out_dir,
            preset_root,
            per_preset,
            relocation_mode,
            args.destination_root,
            args.apply_relocation,
        )
    except ValueError as exc:
        eprint(f"Relocation configuration error: {exc}")
        return 4

    functional_exceptions = functional_exception_records(preset_root, per_preset, per_cabinet)
    write_functional_exceptions_csv(out_dir, functional_exceptions)
    report = {
        "tool": "Voltage Modular Preset Dependency Auditor",
        "topology_summary": topology_result,
        "state_summary": state_result,
        "version": VERSION,
        "preset_root": str(preset_root),
        "voltage_root": str(voltage_root),
        "preset_count": len(presets),
        "cabinet_count": len(cabinets),
        "modpreset_count": len(modpresets),
        "installed_candidate_package_count": len(installed),
        "installed_module_namespace_count": len(installed_namespaces),
        "installed_classpath_count": len(installed_classpaths),
        "installed_packages": sorted(installed),
        "installed_namespaces": sorted(installed_namespaces),
        "parse_status": {str(p.relative_to(preset_root)): state for p, state in parse_status.items()},
        "cabinet_module_instances": {str(p.relative_to(preset_root)): n for p, n in cabinet_instance_counts.items()},
        "presets": {},
        "cabinets": {},
        "modpresets": {
            str(path.relative_to(preset_root)): asdict(target)
            for path, target in modpreset_targets.items()
        },
        "missing_modules": missing,
        "edition": "offline",
        "functional_exceptions": functional_exceptions,
        "scan_cache_summary": {
            "enabled": scan_cache.enabled,
            "dependency_hits": scan_cache.hits["dependencies"],
            "dependency_misses": scan_cache.misses["dependencies"],
            "behavior_hits": scan_cache.hits["behavior"],
            "behavior_misses": scan_cache.misses["behavior"],
            "instance_hits": scan_cache.hits['instances'],
            "instance_misses": scan_cache.misses['instances'],
            "files_hashed": scan_cache.digest_stats['calculations'],
            "digest_reuses": scan_cache.digest_stats['reuses'],
            "bytes_hashed": scan_cache.digest_stats['bytes_hashed'],
        },
        "dependency_summary": {
            "unique_missing_package_count": len(missing),
            "preset_missing_package_count": len({
                d.package_id
                for deps in per_preset.values()
                for d in deps
                if not d.installed
            }),
            "cabinet_missing_package_count": len({
                d.package_id
                for deps in per_cabinet.values()
                for d in deps
                if not d.installed
            }),
            "complete_preset_count": sum(
                1 for path, deps in per_preset.items()
                if is_verified_parse(parse_status[path]) and all(d.installed for d in deps)
            ),
            "incomplete_preset_count": sum(
                1 for path, deps in per_preset.items()
                if is_verified_parse(parse_status[path]) and any(not d.installed for d in deps)
            ),
            "system_only_preset_count": sum(parse_status[p] == 'ok-system-only' for p in per_preset),
            "unverified_preset_count": sum(not is_verified_parse(parse_status[p]) for p in per_preset),
            "complete_cabinet_count": sum(
                1 for path, deps in per_cabinet.items()
                if is_verified_parse(parse_status[path]) and all(d.installed for d in deps)
            ),
            "incomplete_cabinet_count": sum(
                1 for path, deps in per_cabinet.items()
                if is_verified_parse(parse_status[path]) and any(not d.installed for d in deps)
            ),
            "unverified_cabinet_count": sum(not is_verified_parse(parse_status[p]) for p in per_cabinet),
            "functionally_complete_preset_count": sum(
                1 for path, deps in per_preset.items()
                if is_verified_parse(parse_status[path]) and all(d.installed or package_is_cosmetic_unavailable(d.package_id) for d in deps)
            ),
            "functionally_complete_cabinet_count": sum(
                1 for path, deps in per_cabinet.items()
                if is_verified_parse(parse_status[path]) and all(d.installed or package_is_cosmetic_unavailable(d.package_id) for d in deps)
            ),
        },
        "relocation": relocation_report,
        "behavior_summary": dict(Counter(b.preset_type for b in behavior_by_preset.values())),
        "preset_behavior": {
            str(path.relative_to(preset_root)): asdict(b)
            for path, b in behavior_by_preset.items()
        },
    }
    for path, deps in per_preset.items():
        report["presets"][str(path.relative_to(preset_root))] = [
            {
                "module_type": d.module_type,
                "package_id": d.package_id,
                "display_hint": d.display_hint,
                "installed": d.installed,
                "confidence": d.confidence,
            }
            for d in deps
        ]

    for path, deps in per_cabinet.items():
        report["cabinets"][str(path.relative_to(preset_root))] = [
            {
                "module_type": d.module_type,
                "package_id": d.package_id,
                "display_hint": d.display_hint,
                "installed": d.installed,
                "confidence": d.confidence,
            }
            for d in deps
        ]

    ds = report["dependency_summary"]
    lookup = {str(p.relative_to(preset_root)): p for p in per_cabinet}

    def cabinet_csv_consistent() -> bool:
        """Cross-check Cabinet CSV against the authoritative in-memory data.

        Corrupt/malformed report cells should FAIL the check, not crash the audit.
        """
        if not per_cabinet:
            return True
        try:
            with (out_dir / 'cabinet_summary.csv').open(encoding='utf-8-sig', newline='') as fp:
                rows = list(csv.DictReader(fp))
            if len(rows) != len(per_cabinet):
                return False
            for row in rows:
                p = lookup.get(row.get('relative_path', ''))
                if p is None or row.get('parse_status') != parse_status[p]:
                    return False
                if int(row['unique_module_type_count']) != len(per_cabinet[p]):
                    return False
                count = int(row['module_count']) if row['module_count'] else None
                if count != cabinet_instance_counts.get(p):
                    return False
            return True
        except (OSError, KeyError, ValueError, TypeError):
            return False

    with miss_csv.open(encoding="utf-8-sig", newline="") as file:
        csv_missing_ids = {row["package_id"] for row in csv.DictReader(file)}

    checks = {
        "preset_partition": ds["complete_preset_count"] + ds["incomplete_preset_count"] + ds["unverified_preset_count"] == len(per_preset),
        "cabinet_partition": ds["complete_cabinet_count"] + ds["incomplete_cabinet_count"] + ds["unverified_cabinet_count"] == len(per_cabinet),
        "functional_preset_bounds": ds["complete_preset_count"] <= ds["functionally_complete_preset_count"] <= len(per_preset),
        "functional_cabinet_bounds": ds["complete_cabinet_count"] <= ds["functionally_complete_cabinet_count"] <= len(per_cabinet),
        "exception_count": (
            len(functional_exceptions) ==
            ds["functionally_complete_preset_count"] + ds["functionally_complete_cabinet_count"] -
            ds["complete_preset_count"] - ds["complete_cabinet_count"]
        ),
        "missing_identity_count": len(report["missing_modules"]) == ds["unique_missing_package_count"],
        "recognized_system_only_have_zero_dependencies": all(
            not per_preset[p] for p in per_preset if parse_status[p] == 'ok-system-only'
        ),
        "parse_status_rows": len(report['parse_status']) == len(per_preset) + len(per_cabinet),
        "html_generated": html_report.is_file() and (not per_cabinet or cabinet_html_report.is_file()),
        "csv_missing_ids_match": (
            csv_missing_ids
            == set(report['missing_modules'])
        ),
        "topology_outputs_consistent": (args.no_topology or topology_result is None or
            all((out_dir / name).is_file() for name in
                ("topology_summary.csv", "topology_modules.csv", "topology_cables.csv",
                 "topology_buses.csv", "topology_bus_endpoints.csv",
                 "topology_issues.csv", "topology.json", "topology_report.html"))),
        "state_outputs_consistent": (args.no_state or state_result is None or
            all((out_dir / name).is_file() for name in
                (*STATE_OUTPUTS, *(STATE_DETAIL_OUTPUTS if args.state_detail_csv else ())))),
        "cabinet_csv_counts_match": cabinet_csv_consistent(),
    }
    parse_csv = out_dir / 'parse_issues.csv'
    with parse_csv.open('w', encoding='utf-8-sig', newline='') as fp:
        writer = csv.writer(fp)
        writer.writerow(['asset_kind', 'relative_path', 'parse_status', 'dependencies_recovered', 'interpretation'])
        for p, state in sorted(parse_status.items(), key=lambda item: str(item[0]).casefold()):
            if not is_verified_parse(state):
                writer.writerow(['cabinet' if p.suffix.lower() == '.cabinet' else 'preset',
                                 p.relative_to(preset_root).as_posix(), state,
                                 len(per_cabinet.get(p, per_preset.get(p, []))),
                                 ('Possible intentional system-I/O-only patch; requires manual verification'
                                  if state == 'native-system-only-candidate' else
                                  'Empty or unrecognized serialized module list; requires manual verification')])
    unverified_count = ds['unverified_preset_count'] + ds['unverified_cabinet_count']
    cabinet_instance_warnings = [
        p.relative_to(preset_root).as_posix()
        for p, deps in per_cabinet.items()
        if p in cabinet_instance_counts and cabinet_instance_counts[p] < len(deps)
    ]
    coverage = {
        'all_parses_verified': unverified_count == 0,
        'unverified_preset_count': ds['unverified_preset_count'],
        'unverified_cabinet_count': ds['unverified_cabinet_count'],
        'cabinet_instance_count_warnings': cabinet_instance_warnings,
    }
    warnings = []
    if unverified_count:
        warnings.append(f'{unverified_count} file(s) have unverified parsing; see parse_issues.csv')
    if cabinet_instance_warnings:
        warnings.append(f'{len(cabinet_instance_warnings)} cabinet(s) have fewer recovered instance markers than unique module types')
    integrity_passed = all(checks.values())
    report['audit_self_check'] = {
        'passed': integrity_passed,
        'status': ('fail' if not integrity_passed else ('pass-with-warnings' if warnings else 'pass')),
        'checks': checks,
        'coverage': coverage,
        'warnings': warnings,
    }
    diagnostics.append('Audit integrity self-check: ' + ('PASS' if integrity_passed else 'FAIL'))
    diagnostics.append('Audit coverage: ' + ('WARN' if warnings else 'PASS'))
    diagnostics.extend(f'  COVERAGE WARNING: {w}' for w in warnings)
    diagnostics.append(f"Unverified parses: {ds['unverified_preset_count']} presets, {ds['unverified_cabinet_count']} cabinets")
    for test_name, passed in checks.items():
        diagnostics.append(f"  {test_name}: {'PASS' if passed else 'FAIL'}")
    if not integrity_passed:
        print("WARNING: AUDIT INTEGRITY SELF-CHECK FAILED; see diagnostics.txt", file=sys.stderr, flush=True)
    elif warnings:
        print("NOTE: Audit integrity passed with coverage warnings; see parse_issues.csv", flush=True)

    (out_dir / "report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    (out_dir / "diagnostics.txt").write_text(
        "\n".join(diagnostics) + "\n",
        encoding="utf-8",
    )

    print()
    if cabinets:
        complete_cabinets = sum(
            1 for path, deps in per_cabinet.items()
            if is_verified_parse(parse_status[path]) and all(d.installed for d in deps)
        )
        print(f"Cabinets complete: {complete_cabinets}/{len(cabinets)}")
        if cabinet_html_report:
            print(f"Cabinet HTML:       {cabinet_html_report}")
        if cabinet_summary_csv:
            cabinet_missing_unique = len({
                d.package_id
                for deps in per_cabinet.values()
                for d in deps
                if not d.installed
            })
            print(f"Cabinet summary:    {cabinet_summary_csv}")
            print(f"Cabinet modules:    {cabinet_dependencies_csv}")
            print(f"Cabinet missing:    {missing_cabinet_modules_csv}")
            print(f"Cabinet missing unique package IDs: {cabinet_missing_unique}")
    if modpresets:
        resolved_modpresets = sum(
            1 for t in modpreset_targets.values() if t.target_module_type
        )
        print(f"Module presets resolved: {resolved_modpresets}/{len(modpresets)}")
        if modpreset_targets_csv:
            print(f"Module-preset map:  {modpreset_targets_csv}")
    print("Done.")
    if topology_result is not None:
        print(f"Topology:          {out_dir / 'topology_report.html'}")
        print(f"Topology files:    {out_dir / 'topology.json'} + seven CSV tables")
    print(f"HTML report:       {html_report}")
    print(f"Global missing CSV: {miss_csv}")
    print(f"Full CSV:          {dep_csv}")
    print(f"JSON report:       {out_dir / 'report.json'}")
    print(f"Diagnostics:       {out_dir / 'diagnostics.txt'}")
    print(f"Unverified parses: {ds['unverified_preset_count']} presets / {ds['unverified_cabinet_count']} cabinets (see parse_issues.csv)")
    if behavior_types_csv:
        print(f"Preset types:      {behavior_types_csv}")
        print(f"Behavior probe:    {behavior_probe_csv}")
        counts = Counter(b.preset_type for b in behavior_by_preset.values())
        print("Behavior summary:  " + ", ".join(
            f"{k}={counts.get(k, 0)}"
            for k in ("Playable", "Self-running", "Hybrid", "Effect", "Utility", "Ambiguous")
        ))
    if relocation_manifest:
        action = "APPLIED" if args.apply_relocation else "DRY RUN"
        print(
            f"Relocation manifest ({action}): {relocation_manifest} "
            f"[{relocation_report.get('action_count', 0)} preset(s)]"
        )
    print("\nOpen report.html in your browser.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
