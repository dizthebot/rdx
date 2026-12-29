//! On-demand Smali for a single class. Each instruction row points back to the
//! original DEX words. Text formatting never re-encodes the displayed bytes.
use crate::{
    native_cfg::instruction_width,
    native_dex::{DexAnnotationSet, DexClass, DexCode, DexSymbols, DexValue},
    native_engine::disassembly::{method_id, mnemonic, operands},
    native_ir::{DecodedMethod, Instruction, PoolKind},
    project_snapshot::ProjectSnapshot,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    sync::atomic::{AtomicBool, Ordering},
};

mod values;
use values::Symbols;

const MAX_TEXT: usize = 16 * 1024 * 1024;
const MAX_ROWS: usize = 500_000;

#[derive(Default)]
pub struct Listing {
    text: String,
    rows: Vec<Row>,
    pub methods: Vec<Method>,
    pub warnings: Vec<String>,
    pub widest_instruction_bytes: usize,
}

pub struct Method {
    pub id: String,
    pub row: usize,
    pub complete: bool,
}

struct Row {
    start: u32,
    pc: u32,
    units: u8,
    opcode: bool,
}

pub struct Line<'a> {
    pub smali: &'a str,
    pub pc: Option<u32>,
    pub opcode: Option<u8>,
    pub words: &'a [u16],
}

impl Listing {
    pub fn len(&self) -> usize {
        self.rows.len()
    }
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
    pub fn class_smali(&self) -> Option<&str> {
        self.warnings.is_empty().then_some(&self.text)
    }
    pub fn method_smali(&self, index: usize) -> Option<&str> {
        let method = self.methods.get(index)?;
        let end = self
            .methods
            .get(index + 1)
            .map_or(self.text.len(), |m| self.rows[m.row].start as usize);
        method
            .complete
            .then(|| &self.text[self.rows[method.row].start as usize..end])
    }
    pub fn method_at(&self, row: usize) -> Option<usize> {
        self.methods
            .partition_point(|m| m.row <= row)
            .checked_sub(1)
    }
    pub fn row_text(&self, index: usize) -> &str {
        let end = self
            .rows
            .get(index + 1)
            .map_or(self.text.len(), |r| r.start as usize);
        self.text[self.rows[index].start as usize..end].trim_end()
    }
    pub fn line<'a>(&'a self, class: &'a DexClass, index: usize) -> Line<'a> {
        let row = &self.rows[index];
        let words = (row.units > 0)
            .then(|| self.method_at(index))
            .flatten()
            .and_then(|i| class.methods.get(i)?.code.as_ref())
            .and_then(|code| {
                code.instructions
                    .get(row.pc as usize..row.pc as usize + usize::from(row.units))
            })
            .unwrap_or_default();
        Line {
            smali: self.row_text(index),
            pc: (row.units != 0).then_some(row.pc),
            opcode: words.first().filter(|_| row.opcode).map(|w| *w as u8),
            words,
        }
    }
    fn push(&mut self, line: &str) -> Result<()> {
        self.row(line, 0, 0, false)
    }
    fn row(&mut self, line: &str, pc: usize, units: usize, opcode: bool) -> Result<()> {
        ensure!(
            self.rows.len() < MAX_ROWS && self.text.len() + line.len() < MAX_TEXT,
            "Bytecode view exceeds the per-class display limit (16 MiB or 500,000 rows)"
        );
        ensure!(!line.contains(['\n', '\r']), "Invalid line break in Smali");
        self.rows.push(Row {
            start: self.text.len() as u32,
            pc: pc as u32,
            units: units as u8,
            opcode,
        });
        self.widest_instruction_bytes = self.widest_instruction_bytes.max(units * 2);
        self.text.push_str(line);
        self.text.push('\n');
        Ok(())
    }
    fn annotations(
        &mut self,
        symbols: &Symbols,
        annotations: Option<&DexAnnotationSet>,
        indent: &str,
    ) -> Result<()> {
        for annotation in annotations.into_iter().flat_map(|set| set.iter()) {
            let visibility = match annotation.visibility {
                0 => "build",
                1 => "runtime",
                2 => "system",
                _ => bail!("Unknown annotation visibility"),
            };
            self.push(&format!(
                "{indent}.annotation {visibility} {}",
                symbols.ty(annotation.type_idx)?
            ))?;
            for (name, value) in &annotation.elements {
                let text = format!(
                    "{indent}    {} = {}",
                    symbols.name(*name)?,
                    symbols.value(value)?
                );
                for line in text.lines() {
                    self.push(line)?;
                }
            }
            self.push(&format!("{indent}.end annotation"))?;
        }
        Ok(())
    }
}

/// Each request is independent of Java reconstruction and its source cache.
pub fn render(snapshot: &ProjectSnapshot, owner: &str, cancel: &AtomicBool) -> Result<Listing> {
    ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
    let class = snapshot
        .engine()
        .dex_class(owner)
        .context("Class unavailable")?;
    let symbols = Symbols::new(&class.symbols, snapshot);
    let mut out = Listing::default();
    let dir = class.symbols.annotations.get(&class.annotations_offset);
    out.push(&format!(
        ".class {}{}",
        access(class.access_flags, Kind::Class),
        class.descriptor
    ))?;
    if let Some(parent) = &class.superclass {
        out.push(&format!(".super {parent}"))?;
    }
    for interface in &class.interfaces {
        out.push(&format!(".implements {interface}"))?;
    }
    out.annotations(&symbols, dir.and_then(|d| d.class.as_ref()), "")?;
    let mut values = class.static_values.iter();
    for (i, field) in class.fields.iter().enumerate() {
        ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        let mut line = format!(
            ".field {}{}:{}",
            access(field.access_flags, Kind::Field),
            values::identifier(&field.name)?,
            field.field_type
        );
        if field.is_static
            && let Some(v) = values.next()
        {
            write!(line, " = {}", symbols.value(v)?)?;
        }
        out.push(&line)?;
        if let Some(set) = dir.and_then(|d| d.fields.get(i)?.as_ref()) {
            out.annotations(&symbols, Some(set), "    ")?;
            out.push(".end field")?;
        }
    }
    for (i, method) in class.methods.iter().enumerate() {
        ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        out.push("")?;
        out.methods.push(Method {
            id: method_id(method),
            row: out.len(),
            complete: true,
        });
        out.push(&format!(
            ".method {}{}({}){}",
            access(method.access_flags, Kind::Method),
            values::identifier(&method.name)?,
            method.parameters.join(""),
            method.return_type
        ))?;
        if let Some(code) = &method.code {
            out.push(&format!("    .registers {}", code.registers))?;
        }
        if let Some(d) = dir {
            out.annotations(&symbols, d.methods.get(i).and_then(Option::as_ref), "    ")?;
            let mut word = usize::from(method.access_flags & 8 == 0);
            for (n, ty) in method.parameters.iter().enumerate() {
                if let Some(set) = d.parameters.get(i).and_then(|p| p.get(n)?.as_ref()) {
                    out.push(&format!("    .param p{word}"))?;
                    out.annotations(&symbols, Some(set), "        ")?;
                    out.push("    .end param")?;
                }
                word += if matches!(ty.as_ref(), "J" | "D") {
                    2
                } else {
                    1
                };
            }
        }
        if let Some(code) = &method.code {
            let checkpoint = (out.len(), out.text.len());
            if let Err(error) = body(&mut out, &symbols, code, cancel) {
                ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
                out.rows.truncate(checkpoint.0);
                out.text.truncate(checkpoint.1);
                out.methods[i].complete = false;
                let warning = format!("{}: {error}", method.name);
                if out.warnings.len() < 8 {
                    out.warnings.push(warning.clone());
                }
                out.push(&format!("    # Smali unavailable — {warning}"))?;
                raw_body(&mut out, code)?;
            }
        }
        out.push(".end method")?;
    }
    Ok(out)
}

#[derive(Clone, Copy)]
enum Kind {
    Class,
    Field,
    Method,
}
fn access(flags: u32, kind: Kind) -> String {
    let mut text = String::new();
    for (bit, word) in [
        (1, "public"),
        (2, "private"),
        (4, "protected"),
        (8, "static"),
        (16, "final"),
        (32, "synchronized"),
        (
            64,
            if matches!(kind, Kind::Method) {
                "bridge"
            } else {
                "volatile"
            },
        ),
        (
            128,
            if matches!(kind, Kind::Method) {
                "varargs"
            } else {
                "transient"
            },
        ),
        (256, "native"),
        (512, "interface"),
        (1024, "abstract"),
        (2048, "strictfp"),
        (4096, "synthetic"),
        (8192, "annotation"),
        (16384, "enum"),
        (65536, "constructor"),
        (131072, "declared-synchronized"),
    ] {
        if flags & bit != 0 {
            text.push_str(word);
            text.push(' ');
        }
    }
    text
}

fn raw_body(out: &mut Listing, code: &DexCode) -> Result<()> {
    let mut pc = 0;
    while pc < code.instructions.len() {
        let Ok((width, payload)) = instruction_width(&code.instructions, pc) else {
            let remaining = code.instructions.len() - pc;
            return raw_data_labeled(
                out,
                pc,
                remaining,
                &format!("    # malformed/unsupported raw data ({remaining} code units)"),
            );
        };
        if payload {
            let kind = match code.instructions[pc] {
                0x0100 => "packed-switch payload",
                0x0200 => "sparse-switch payload",
                0x0300 => "array-data payload",
                _ => "payload",
            };
            raw_data_labeled(
                out,
                pc,
                width,
                &format!("    # {kind} (raw, {width} code units)"),
            )?;
        } else {
            let word = code.instructions[pc];
            out.row(
                &format!("    # {}", mnemonic(word as u8, word)),
                pc,
                width,
                true,
            )?;
        }
        pc += width;
    }
    Ok(())
}

fn raw_data_labeled(out: &mut Listing, pc: usize, width: usize, label: &str) -> Result<()> {
    for offset in (0..width).step_by(5) {
        let text = if offset == 0 {
            label
        } else {
            "    # data (cont.)"
        };
        out.row(text, pc + offset, (width - offset).min(5), false)?;
    }
    Ok(())
}

fn signed_delta(delta: i32) -> String {
    if delta >= 0 {
        format!("+0x{:04x}", delta as u32)
    } else {
        format!("-0x{:04x}", delta.unsigned_abs())
    }
}

fn body(out: &mut Listing, symbols: &Symbols, code: &DexCode, cancel: &AtomicBool) -> Result<()> {
    let words = &code.instructions;
    ensure!(
        words.len() <= MAX_ROWS * 2,
        "Method exceeds the instruction budget"
    );
    let decoded = DecodedMethod::decode(code)?;
    let mut labels = BTreeSet::new();
    let mut switches = BTreeMap::new();
    for insn in &decoded.instructions {
        if let Some(target) = insn.branch_target {
            labels.insert(target);
        }
        if let Some(target) = insn.payload_target {
            labels.insert(target);
            if insn.opcode != 0x26 {
                ensure!(
                    switches.insert(target, insn.pc).is_none(),
                    "Shared switch payload"
                );
                for (_, target, _) in cases(words, target, insn.pc) {
                    labels.insert(target);
                }
            }
        }
    }
    let mut try_starts: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut try_ends: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut catch_entries: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    for (idx, region) in code.try_regions.iter().enumerate() {
        let start = region.start as usize;
        let end = region.end as usize;
        labels.extend([start, end]);
        let mut handler_preview = Vec::new();
        for (h_idx, (ty, handler)) in region.catches.iter().enumerate() {
            let h_pc = *handler as usize;
            labels.insert(h_pc);
            let kind = ty
                .as_ref()
                .map_or_else(|| "catchall".into(), |ty| format!("catch {ty}"));
            if h_idx < 4 {
                handler_preview.push(format!("{kind} -> :loc_{h_pc:04x}"));
            }
            catch_entries.entry(h_pc).or_default().push(format!(
                "    # {kind} [try#{idx}] for :loc_{start:04x}..:loc_{end:04x}"
            ));
        }
        if region.catches.len() > 4 {
            handler_preview.push(format!("+{} more", region.catches.len() - 4));
        }
        let summary = if handler_preview.is_empty() {
            "no handlers".into()
        } else {
            handler_preview.join(", ")
        };
        try_starts.entry(start).or_default().push(format!(
            "    # try#{idx} {{:loc_{start:04x} .. :loc_{end:04x}}} -> {summary}"
        ));
        try_ends.entry(end).or_default().push(format!(
            "    # end try#{idx} {{:loc_{start:04x} .. :loc_{end:04x}}}"
        ));
    }
    let mut iter = decoded.instructions.iter().peekable();
    let mut pc = 0;
    while pc < words.len() {
        ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        if let Some(ends) = try_ends.remove(&pc) {
            for line in ends {
                out.push(&line)?;
            }
        }
        if labels.remove(&pc) {
            out.push(&format!("    :loc_{pc:04x}"))?;
        }
        if let Some(catches) = catch_entries.remove(&pc) {
            for line in catches {
                out.push(&line)?;
            }
        }
        if let Some(starts) = try_starts.remove(&pc) {
            for line in starts {
                out.push(&line)?;
            }
        }
        if let Some(insn) = iter.next_if(|i| i.pc == pc) {
            let text = instruction(symbols, insn, &words[pc..pc + insn.width])?;
            out.row(&text, pc, insn.width, true)?;
            pc += insn.width;
        } else {
            let (width, payload) = instruction_width(words, pc)?;
            ensure!(payload, "Missing instruction at {pc:x}");
            payload_lines(out, words, pc, width, switches.get(&pc).copied())?;
            pc += width;
        }
    }
    if let Some(ends) = try_ends.remove(&pc) {
        for line in ends {
            out.push(&line)?;
        }
    }
    if labels.remove(&pc) {
        out.push(&format!("    :loc_{pc:04x}"))?;
    }
    ensure!(labels.is_empty(), "Label outside instruction boundaries");
    if !code.try_regions.is_empty() {
        out.push(&format!(
            "    # Exception handlers ({} try range(s))",
            code.try_regions.len()
        ))?;
        for (idx, region) in code.try_regions.iter().enumerate() {
            for (ty, handler) in region.catches.iter() {
                let directive = ty
                    .as_ref()
                    .map_or_else(|| ".catchall".into(), |ty| format!(".catch {ty}"));
                out.push(&format!(
                    "    {directive} {{:loc_{:04x} .. :loc_{:04x}}} :loc_{handler:04x}  # try#{idx}",
                    region.start, region.end
                ))?;
            }
        }
    }
    Ok(())
}

fn instruction(symbols: &Symbols, insn: &Instruction, w: &[u16]) -> Result<String> {
    let op = insn.opcode;
    let name = mnemonic(op, w[0]);
    let mut args = operands(op, w, insn.pc);
    if let Some(target) = insn.branch_target.or(insn.payload_target) {
        args.truncate(args.rfind('@').context("Missing branch operand")?);
        write!(args, ":loc_{target:04x}")?;
    }
    if matches!(op, 0x25 | 0x74..=0x78 | 0xfb | 0xfd) && w[0] >> 8 == 0 {
        args = "{}".into();
    }
    if matches!(op, 0x18 | 0x19) {
        args.push('L');
    }
    if let Some(r) = insn.reference {
        let value = match r.kind {
            PoolKind::String => symbols.value(&DexValue::String(r.index))?,
            PoolKind::Field => symbols.field(r.index)?,
            PoolKind::Method => symbols.method(r.index)?,
            PoolKind::Type => symbols.ty(r.index)?.to_owned(),
            PoolKind::Proto => symbols.proto(r.index)?,
            PoolKind::MethodHandle => symbols.handle(r.index)?,
            PoolKind::CallSite => symbols.call_site(r.index)?,
        };
        write!(args, ", {value}")?;
        if let Some(proto) = insn.prototype {
            write!(args, ", {}", symbols.proto(u32::from(proto))?)?;
        }
    }
    Ok(format!("    {name} {args}").trim_end().to_owned())
}

fn int(w: &[u16], at: usize) -> i32 {
    (u32::from(w[at]) | (u32::from(w[at + 1]) << 16)) as i32
}
/// DecodedMethod checked payload bounds, signed targets, and instruction boundaries.
fn cases(words: &[u16], pc: usize, base: usize) -> impl Iterator<Item = (i32, usize, i32)> + '_ {
    let count = usize::from(words[pc + 1]);
    let packed = words[pc] == 0x0100;
    let targets = pc + if packed { 4 } else { 2 + count * 2 };
    (0..count).map(move |i| {
        let key = if packed {
            int(words, pc + 2).wrapping_add(i as i32)
        } else {
            int(words, pc + 2 + i * 2)
        };
        let delta = int(words, targets + 2 * i);
        (key, (base as i64 + i64::from(delta)) as usize, delta)
    })
}
fn payload_lines(
    out: &mut Listing,
    w: &[u16],
    pc: usize,
    _width: usize,
    base: Option<usize>,
) -> Result<()> {
    let packed = w[pc] == 0x0100;
    if w[pc] == 0x0300 {
        let size = usize::from(w[pc + 1]);
        let count = int(w, pc + 2) as u32 as usize;
        out.row(&format!("    .array-data {size}"), pc, 4, false)?;
        for i in 0..count {
            let start = pc + 4 + i * size / 2;
            let value = if size == 1 {
                u64::from((w[start] >> (8 * (i % 2))) & 255)
            } else {
                (0..size / 2).fold(0u64, |v, n| v | u64::from(w[start + n]) << (16 * n))
            };
            let suffix = match size {
                1 => "t",
                2 => "s",
                4 => "",
                _ => "L",
            };
            let line = format!("        0x{value:x}{suffix}");
            if size == 1 && i % 2 == 1 {
                out.push(&line)?;
            } else {
                out.row(&line, start, (size / 2).max(1), false)?;
            }
        }
        out.push("    .end array-data")?;
    } else {
        let base = base.context("Unreferenced switch payload")?;
        let count = usize::from(w[pc + 1]);
        if packed {
            let first = int(w, pc + 2);
            let header = if count == 0 {
                format!("    .packed-switch {first}  # 0 cases, switch @{base:04x}")
            } else {
                let last = first.wrapping_add((count - 1) as i32);
                format!(
                    "    .packed-switch {first}  # cases {first}..={last} ({count}), switch @{base:04x}"
                )
            };
            out.row(&header, pc, 4, false)?;
            for (i, (key, target, delta)) in cases(w, pc, base).enumerate() {
                out.row(
                    &format!(
                        "        :loc_{target:04x}  # case {key} ({})",
                        signed_delta(delta)
                    ),
                    pc + 4 + 2 * i,
                    2,
                    false,
                )?;
            }
            out.push("    .end packed-switch")?;
        } else {
            let case_word = if count == 1 { "case" } else { "cases" };
            out.row(
                &format!("    .sparse-switch  # {count} {case_word}, switch @{base:04x}"),
                pc,
                2,
                false,
            )?;
            let entries: Vec<_> = cases(w, pc, base).collect();
            for (i, &(key, target, delta)) in entries.iter().enumerate() {
                out.row(
                    &format!(
                        "        {key} -> :loc_{target:04x}  # key[{i}], {}",
                        signed_delta(delta)
                    ),
                    pc + 2 + 2 * i,
                    2,
                    false,
                )?;
            }
            out.push("    .end sparse-switch")?;
            // Sparse targets follow the keys array in DEX; map each target word pair
            // explicitly to preserve original offsets and bytes without unlabeled dumps.
            let target_base = pc + 2 + 2 * count;
            for (i, &(key, target, delta)) in entries.iter().enumerate() {
                out.row(
                    &format!(
                        "    # sparse target[{i}] (case {key}) -> :loc_{target:04x} ({})",
                        signed_delta(delta)
                    ),
                    target_base + 2 * i,
                    2,
                    false,
                )?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_dex::{DexCode, DexTryRegion};
    use std::sync::Arc;

    fn render_code(code: DexCode) -> (Listing, String) {
        let project = ProjectSnapshot::open(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hello.dex"),
        )
        .unwrap();
        let class = project.engine().dex_class("sample.Hello").unwrap();
        let symbols = Symbols::new(&class.symbols, &project);
        let mut out = Listing::default();
        let cancel = AtomicBool::new(false);
        if let Err(err) = body(&mut out, &symbols, &code, &cancel) {
            out.rows.clear();
            out.text.clear();
            out.warnings.push(err.to_string());
            out.push(&format!("    # Smali unavailable — {err}"))
                .unwrap();
            raw_body(&mut out, &code).unwrap();
        }
        let text = out.text.clone();
        (out, text)
    }

    #[test]
    fn synthetic_packed_sparse_exceptions_and_malformed_payloads() {
        // 1. Synthetic packed-switch + typed catch + catchall
        // 0000: packed-switch v0, @0008 (delta=+8)
        // 0003: return-void
        // 0004: return-void (case 10)
        // 0005: return-void (case 11)
        // 0006: return-void (catch IOException)
        // 0007: return-void (catchall)
        // 0008: packed-switch-payload (size=2, first_key=10, deltas=+4, +5)
        let packed = DexCode {
            registers: 1,
            ins: 1,
            outs: 0,
            tries: 1,
            offset: 0,
            instructions: vec![
                0x002b, 8, 0,      // packed-switch v0, +8
                0x000e, // return-void @0003
                0x000e, // return-void @0004
                0x000e, // return-void @0005
                0x000e, // return-void @0006
                0x000e, // return-void @0007
                0x0100, 2, 10, 0, 4, 0, 5, 0, // payload @0008
            ],
            try_regions: vec![DexTryRegion {
                start: 3,
                end: 6,
                catches: Arc::from([(Some(Arc::from("Ljava/io/IOException;")), 6), (None, 7)]),
            }],
        };
        let (listing, text) = render_code(packed);
        assert!(listing.warnings.is_empty(), "{text}");
        assert!(
            text.contains(".packed-switch 10  # cases 10..=11 (2), switch @0000"),
            "{text}"
        );
        assert!(text.contains(":loc_0004  # case 10 (+0x0004)"), "{text}");
        assert!(text.contains(":loc_0005  # case 11 (+0x0005)"), "{text}");
        assert!(text.contains("# try#0 {:loc_0003 .. :loc_0006} -> catch Ljava/io/IOException; -> :loc_0006, catchall -> :loc_0007"), "{text}");
        assert!(
            text.contains("# end try#0 {:loc_0003 .. :loc_0006}"),
            "{text}"
        );
        assert!(
            text.contains("# catch Ljava/io/IOException; [try#0] for :loc_0003..:loc_0006"),
            "{text}"
        );
        assert!(
            text.contains("# catchall [try#0] for :loc_0003..:loc_0006"),
            "{text}"
        );
        assert!(
            text.contains(
                ".catch Ljava/io/IOException; {:loc_0003 .. :loc_0006} :loc_0006  # try#0"
            ),
            "{text}"
        );

        // 2. Synthetic sparse-switch with negative and positive keys
        // 0000: sparse-switch v0, @0006 (delta=+6)
        // 0003: return-void
        // 0004: return-void (key -5)
        // 0005: return-void (key 42)
        // 0006: sparse-switch-payload (size=2, keys=[-5, 42], deltas=[+4, +5])
        let neg5 = (-5i32) as u32;
        let sparse = DexCode {
            registers: 1,
            ins: 1,
            outs: 0,
            tries: 0,
            offset: 0,
            instructions: vec![
                0x002c,
                6,
                0,      // sparse-switch v0, +6
                0x000e, // @0003
                0x000e, // @0004
                0x000e, // @0005
                0x0200,
                2,
                neg5 as u16,
                (neg5 >> 16) as u16,
                42,
                0,
                4,
                0,
                5,
                0,
            ],
            try_regions: vec![],
        };
        let (listing, text) = render_code(sparse);
        assert!(listing.warnings.is_empty(), "{text}");
        assert!(
            text.contains(".sparse-switch  # 2 cases, switch @0000"),
            "{text}"
        );
        assert!(
            text.contains("-5 -> :loc_0004  # key[0], +0x0004"),
            "{text}"
        );
        assert!(
            text.contains("42 -> :loc_0005  # key[1], +0x0005"),
            "{text}"
        );
        assert!(
            text.contains("# sparse target[0] (case -5) -> :loc_0004 (+0x0004)"),
            "{text}"
        );
        assert!(
            text.contains("# sparse target[1] (case 42) -> :loc_0005 (+0x0005)"),
            "{text}"
        );

        // 3. Synthetic malformed sparse-switch (non-increasing keys: [42, 10])
        let malformed_sparse = DexCode {
            registers: 1,
            ins: 1,
            outs: 0,
            tries: 0,
            offset: 0,
            instructions: vec![
                0x002c, 6, 0, // sparse-switch v0, +6
                0x000e, 0x000e, 0x000e, 0x0200, 2, 42, 0, 10, 0, 4, 0, 5, 0,
            ],
            try_regions: vec![],
        };
        let (listing, text) = render_code(malformed_sparse);
        assert!(!listing.warnings.is_empty());
        assert!(text.contains("# Smali unavailable"), "{text}");
        assert!(
            text.contains("# sparse-switch payload (raw, 10 code units)"),
            "{text}"
        );
    }
}
