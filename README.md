# Voltage Modular Preset Auditor

Audits a folder of Voltage Modular presets for missing modules, structure, and more.

**v0.7.1 Offline** is a community-developed tool for Cherry Audio Voltage Modular. It reads saved files and compares their module identities with your local installation. It runs on your computer using the Python standard library. The reports open in a browser without a server or an internet connection.

## Run on Windows

1. Extract the entire ZIP into its own folder. Keep the launcher and Python scripts together.
2. Install Python 3.10 or later if needed. You can check your Python version with `py -3 --version`.
3. Drag a folder of presets or cabinets onto **Run VM Preset Auditor.bat**. You can also double-click the launcher and paste the folder path.
4. Open **_VM_Audit_Offline/report.html** inside the scanned folder. The missing-module table sorts by column. The theme button cycles between Auto, Dark, and Light.

Open **examples/report.html** to explore the interface before scanning. All filenames and module identities in that example are fictional.

## Command line

```powershell
py -3 vm_preset_auditor.py "D:\Voltage Presets"
py -3 vm_preset_auditor.py "D:\Voltage Presets" --voltage-root "D:\Voltage Data" --out "D:\Audit Results"
py -3 vm_preset_auditor.py --help
```

On macOS use `python3` in place of `py -3`. For `--voltage-root`, select the folder **containing** the `Modules` folder. The defaults are `%APPDATA%\Voltage` on Windows and `~/Library/Application Support/Voltage` on macOS. If the inventory folder cannot be found, check the path and rerun before interpreting missing-module counts.

The scanner searches subfolders for `.voltagepreset`, `.cabinet`, and `.modpreset` files. By default it reads the originals and writes to `_VM_Audit_Offline`. Use the same output folder for subsequent scans of the same library to reuse its caches. Choose a separate folder for each library or edition.

Keep the `.vm-offline-audit` marker in the output folder. On later scans, the auditor replaces its reports and removes obsolete exports. If it finds a conflicting report or cache filename in a folder it cannot recognize, it stops before changing those files. Choose a new folder with `--out` to continue.

## Read the results

| File | What it tells you |
| --- | --- |
| `report.html` | Which presets and cabinets reference locally missing modules, which appear complete, and which files could not be verified. |
| `cabinet_report.html` | Cabinet-only results when the scan includes cabinets. The cabinet summary CSV distinguishes saved module instances from unique module types. |
| `missing_modules.csv` | One row per missing package ID with counts of distinct presets and cabinets affected. Local absence leaves account ownership unknown. |
| `preset_dependencies.csv` and `cabinet_dependencies.csv` | Per-file module identities and local installation matches. Repeated instances of a module in one file count once in the affected-file total. |
| `modpreset_targets.csv` | Candidate targets for module presets, the resolution method, confidence, and evidence. |
| `topology_report.html` | Saved modules, cables, and buses, with unresolved endpoints and coverage. |
| `state_report.html` | Saved Variations and mappings, with evidence and coverage for each feature. |
| `report.json`, `parse_issues.csv`, and `diagnostics.txt` | Machine-readable findings, parse issues, and integrity checks. An unverified parse has its own status. |
| `preset_types.csv` and `behavior_probe.csv` | Inferred playable, self-running, hybrid, effect, or utility behavior. Ambiguous cases retain their evidence. |

Strict completeness requires a verified parse and every current dependency to match the local inventory. Functional completeness also allows confirmed decorative blank panels. The report lists each exception. A system-only preset is recognized only when the expected host structure can be verified.

Native Variation records preserve saved names, IDs, and field values. Linking the active integer to a particular snapshot is an inference. MIDI CC and DAW rows reflect recognized saved assignment layouts. Perform rows identify candidate mappings and explain the evidence for the target and source slot. Runtime recall, automation playback, and opaque module data have separate coverage.

## Large libraries

The complete decoded state inventory is streamed to `state.json.gz`. The state HTML has a 16 MiB budget for detailed previews and reports omissions. Use `--state-detail-csv` for additional per-control and Variation-field exports. The default per-asset maximum for the state and topology passes is 24 MiB. Coverage records show skipped or undecodable assets.

Use `--no-state` or `--no-topology` to skip those exports, or `--no-scan-cache` to force a fresh scan. To package your own completed report without its caches, use the command below. Audit files may contain local paths, preset names, and installation details. Inspect a report before sharing it.

```powershell
py -3 vm_report_storage.py "D:\Voltage Presets\_VM_Audit_Offline" --share-only
```

The optional `--copy-missing` and `--move-missing` commands produce a relocation preview. Review `relocation_manifest.csv` before using `--apply-relocation` to carry out a copy or move.

## Run the tests

From the extracted folder, run `py -3 -m unittest discover -s tests` on Windows or `python3 -m unittest discover -s tests` on macOS or Linux. The included tests generate their input locally.
