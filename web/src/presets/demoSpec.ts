export const DEMO_AMP_SPEC_TOML = `schema_version = 1

[device]
id = "generic-amp-v1"
name = "Generic Amp Modeler"
identity_reply_mask = "F0 7E ?? 06 02 00 21 45 F7"
min_frame_interval_ms = 8

[envelopes.param_write]
prefix = "F0 00 21 45 12"
suffix = "F7"
payload_span = { start_from_head = 5, end_from_tail = 2 }
transforms = [
  { kind = "MsbBlockPack", data_bytes_per_block = 7, bit_order = "LsbFirst", msb_at_head = true }
]

[envelopes.param_write.integrity]
domain = "wire"
input_span = { start_from_head = 5, end_from_tail = 2 }
target_span = { start_from_head = 10, end_from_tail = 1 }
codec = "u7_be"
alg = { kind = "ModSum", modulus = 128, init = 0, twos_complement = true, out_mask = 127 }

[[parameters]]
id = "amp.drive"
label = "Amp Drive"
group = "Amp"
scale = { kind = "Linear", raw_min = 0, raw_max = 1000, phys_min = 0.0, phys_max = 10.0, unit = "" }

[parameters.binding]
kind = "sys_ex"
write_envelope = "param_write"
write_template_unpacked = "01 04 00 00"
write_lens = { bit_offset = 16, bit_width = 16, signed = false, endian = "Little" }

[[parameters]]
id = "eq.cutoff"
label = "Low Pass Cutoff"
group = "EQ"
scale = { kind = "Log", raw_min = 0, raw_max = 127, phys_min = 100.0, phys_max = 12000.0, unit = "Hz" }

[parameters.binding]
kind = "cc7"
ch = 0
cc = 74

[[parameters]]
id = "fx.bypass"
label = "FX Active"
group = "FX"
scale = { kind = "Toggle", off_raw = 0, on_raw = 127 }

[parameters.binding]
kind = "cc7"
ch = 0
cc = 80

[[parameters]]
id = "reverb.mode"
label = "Reverb Mode"
group = "Reverb"
scale = { kind = "Enum", options = [{ raw = 0, label = "Off" }, { raw = 1, label = "Room" }, { raw = 2, label = "Hall" }, { raw = 3, label = "Plate" }] }

[parameters.binding]
kind = "cc7"
ch = 0
cc = 81
`;

export const DEMO_PEDAL_SPEC_TOML = `schema_version = 1

[device]
id = "foot-pedal-v1"
name = "MIDI Foot Pedal"
min_frame_interval_ms = 4

[envelopes]

[[parameters]]
id = "pedal.exp1"
label = "Expression 1"
group = "Pedal"
scale = { kind = "Linear", raw_min = 0, raw_max = 127, phys_min = 0.0, phys_max = 100.0, unit = "%" }

[parameters.binding]
kind = "cc7"
ch = 0
cc = 11
`;
