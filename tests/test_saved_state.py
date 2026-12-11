"""Synthetic records exercise the local reader and its evidence boundaries."""
import hashlib
from pathlib import Path
import struct
import tempfile
import unittest

from vm_perform import with_perform_candidates
from vm_state import decode_state

UID = "0123456789abcdef0123456789abcdef"


def count(value):
    width=(value.bit_length()+7)//8
    return bytes([width])+value.to_bytes(width,'little')

def value(x):
    if type(x) is bool:return b'\x02' if x else b'\x03'
    if type(x) is int:return b'\x01'+struct.pack('<i',x)
    if type(x) is float:return b'\x04'+struct.pack('<d',x)
    if isinstance(x,str):return b'\x05'+x.encode()+b'\0'
    if isinstance(x,bytes):return b'\x08'+x
    raise TypeError(type(x))

def tree(name,props=(),children=()):
    raw=name.encode()+b'\0'+count(len(props))
    for key,val in props:
        encoded=value(val)
        raw+=key.encode()+b'\0'+count(len(encoded))+encoded
    return raw+count(len(children))+b''.join(children)

def module(extra=(),uid=UID,name='module_0'):
    return tree(name,[('module-type','com/test/synthetic/Synthetic'),('module-id',uid),
        ('module-locationX',0),('module-width',100),('bVariationsAffectThisModule',True),
        ('bypassed',False),*extra])

def preset(mods=None,mappings=(),root_children=(),perform=()):
    return tree('main',[('preset_File_Version',1)],
        [tree('busManager'),tree('cabinets',children=[tree('cabinet_0',children=mods or [module()])]),
         tree('cables'),tree('controllerMappings',children=mappings),tree('performanceNames',perform),*root_children])

def assignment(kind=4,uid=UID,lo=0.0,hi=1.0,extra=()):
    return tree('c_0',[('moduleUUID',uid),('controlName','Gain'),('controller_min',lo),
        ('controller_max',hi),('controlType',kind),('curve',0.0),('autoParamIndex',0),
        ('autoParamName','Synthetic:Gain'),*extra])


class SavedEvidenceTests(unittest.TestCase):
    def decode(self, raw):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "Synthetic.voltagepreset"
            path.write_bytes(raw)
            return decode_state(path)

    def test_saved_midi_and_daw_and_inferred_perform(self):
        common = [("moduleUUID", UID), ("controlName", "Gain"), ("controller_min", 0.0), ("controller_max", 1.0)]
        midi = tree("c_1", [*common, ("controlType", 1), ("data", bytes([0xB2, 74, 16])), ("curve", 0.0)])
        perform = tree("c_2", [*common, ("controlType", 3), ("perfControllerName", "Knob 2"), ("curve", 0.0)])
        state = self.decode(preset([module([("Gain", 0.25)])], [assignment(), midi, perform],
                                   perform=[("knobText2", "Level"), ("knobText2-value", 0.5)]))
        daw, midi, perform = state["mappings"]
        self.assertEqual(daw["kind"], "daw-automation")
        self.assertEqual(midi["kind"], "midi-cc")
        self.assertEqual((midi["midi_message"]["channel"], midi["midi_message"]["cc"]), (3, 74))
        self.assertEqual(perform["kind"], "unverified-mapping")
        candidates = with_perform_candidates(state)["perform_mapping_candidates"]
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["source_index_inferred"], 2)

    def test_active_integer_keeps_its_saved_value(self):
        saved_module = tree("mod_0", [("module-id", UID), ("Gain", 0.5)])
        body = tree("snapshot", [("numModule", 1)], [saved_module])
        record = tree("snapshot_0", [("name", "Wide"), ("id", 101)], [body])
        for active, candidate in [(0, "snapshot_0"), (9, None)]:
            with self.subTest(active=active):
                section = tree("snapshots", [("num-snaps", 1), ("active-snapshot", active)], [record])
                state = self.decode(preset(root_children=[section]))
                self.assertEqual(state["variation_count"], 1)
                self.assertEqual(state["variation_section"]["active_snapshot_raw"], active)
                self.assertEqual(state["variation_section"]["active_record_candidate"], candidate)
                self.assertEqual(len(state["modules"]), 1)

    def test_mapping_shaped_private_data_stays_opaque(self):
        private = assignment()
        state = self.decode(preset([module([("ModuleStateData", private)])]))
        self.assertEqual(state["mappings"], [])
        self.assertEqual(state["opaque"][0]["bytes"], len(private))
        self.assertEqual(state["opaque"][0]["sha256"], hashlib.sha256(private).hexdigest())
