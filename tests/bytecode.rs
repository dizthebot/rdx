use rdx::{bytecode, project_snapshot::ProjectSnapshot};
use std::{path::Path, sync::atomic::AtomicBool};

fn fixture(file: &str) -> ProjectSnapshot {
    ProjectSnapshot::open(
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(file),
    )
    .unwrap()
}

#[test]
fn bytecode_preserves_every_original_word_and_method_identity() {
    for file in [
        "hello.dex",
        "bytecode.dex",
        "navigation.apk",
        "metadata-plugins/classes.dex",
        "androguard_context.dex",
    ] {
        let project = fixture(file);
        for owner in &project.project().classes {
            let class = project.engine().dex_class(owner).unwrap();
            let listing = bytecode::render(&project, owner, &AtomicBool::new(false)).unwrap();
            let text = listing
                .class_smali()
                .unwrap_or_else(|| panic!("{owner}: {:?}", listing.warnings));
            assert!(text.starts_with(".class "));
            assert!(text.contains(class.descriptor.as_ref()));
            assert_eq!(listing.methods.len(), class.methods.len());
            for (index, method) in class.methods.iter().enumerate() {
                let start = listing.methods[index].row;
                let end = listing
                    .methods
                    .get(index + 1)
                    .map_or(listing.len(), |m| m.row);
                assert!(
                    listing
                        .method_smali(index)
                        .unwrap()
                        .trim_end()
                        .ends_with(".end method")
                );
                let mut words = vec![];
                for n in start..end {
                    let line = listing.line(class, n);
                    if let Some(pc) = line.pc {
                        assert_eq!(pc as usize, words.len());
                    }
                    if let Some(op) = line.opcode {
                        assert_eq!(op, line.words[0].to_le_bytes()[0]);
                    }
                    words.extend_from_slice(line.words);
                }
                assert_eq!(
                    words,
                    method
                        .code
                        .as_ref()
                        .map_or(&[][..], |c| &c.instructions[..])
                );
            }
        }
    }
}

#[test]
fn bytecode_handles_switches_dynamic_references_and_wide_arguments() {
    let project = fixture("bytecode.dex");
    let listing = bytecode::render(&project, "sample.Bytecode", &AtomicBool::new(false)).unwrap();
    let text = listing.class_smali().unwrap();
    for token in [
        ".packed-switch -2",
        "-100 -> :loc_",
        ".catchall {:loc_",
        ".array-data 1",
        ".param p2",
        ".subannotation Lsample/Nested;",
        "invoke-static@Lsample/Bytecode;->data()[B",
        "invoke-custom {}, call_site_0(",
    ] {
        assert!(text.contains(token), "missing {token}");
    }
    assert!(bytecode::render(&project, "sample.Bytecode", &AtomicBool::new(true)).is_err());
}

#[test]
fn malformed_method_keeps_raw_data_and_other_methods_copyable() {
    let intact = fixture("bytecode.dex");
    let class = intact.engine().dex_class("sample.Bytecode").unwrap();
    let code = class.methods[0].code.as_ref().unwrap();
    let mut bytes = include_bytes!("fixtures/bytecode.dex").to_vec();
    bytes[code.offset as usize + 16] = 0x73; // reserved opcode
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("reserved.dex");
    std::fs::write(&path, bytes).unwrap();
    let project = ProjectSnapshot::open(&path).unwrap();
    let class = project.engine().dex_class("sample.Bytecode").unwrap();
    let listing = bytecode::render(&project, "sample.Bytecode", &AtomicBool::new(false)).unwrap();
    assert!(listing.class_smali().is_none());
    assert!(listing.method_smali(0).is_none());
    assert!(listing.method_smali(1).is_some());
    let raw = (0..listing.methods[1].row)
        .flat_map(|i| listing.line(class, i).words.iter().copied())
        .collect::<Vec<_>>();
    assert_eq!(raw, class.methods[0].code.as_ref().unwrap().instructions);
}

#[test]
fn bytecode_includes_parameter_annotations_and_descriptors() {
    let project = fixture("metadata-plugins/classes.dex");
    let text = project
        .project()
        .classes
        .iter()
        .map(|name| {
            bytecode::render(&project, name, &AtomicBool::new(false))
                .unwrap()
                .class_smali()
                .unwrap()
                .to_owned()
        })
        .collect::<String>();
    assert!(text.contains(".annotation runtime Lretrofit2/http/GET;"));
    assert!(text.contains(".param p1"));
    assert!(text.contains(".end param"));
    assert!(text.contains(".end field"));
}

#[test]
fn bytecode_presents_readable_packed_sparse_switches_and_exception_ranges() {
    let project = fixture("bytecode.dex");
    let class = project.engine().dex_class("sample.Bytecode").unwrap();
    let listing = bytecode::render(&project, "sample.Bytecode", &AtomicBool::new(false)).unwrap();
    let text = listing.class_smali().unwrap();

    // Packed switch header shows case range & switch owner; each case shows explicit key + delta.
    assert!(
        text.contains(".packed-switch -2  # cases -2..="),
        "missing packed-switch range header:\n{text}"
    );
    assert!(
        text.contains("# case -2 (+0x"),
        "missing packed-switch case annotation:\n{text}"
    );

    // Sparse switch header shows case count & switch owner; keys and target words are explicitly
    // labeled without falling back to an unlabeled `# data` wall.
    assert!(
        text.contains(".sparse-switch  # "),
        "missing sparse-switch header:\n{text}"
    );
    assert!(
        text.contains("-100 -> :loc_") && text.contains("# key[0]"),
        "missing sparse-switch key annotation:\n{text}"
    );
    assert!(
        text.contains("# sparse target[0] (case -100) -> :loc_"),
        "missing sparse-switch target word annotation:\n{text}"
    );
    assert!(
        !text.contains("    # data\n"),
        "valid switches should not emit unlabeled # data rows:\n{text}"
    );

    // Exception ranges show inline try/end-try/catch annotations plus grouped bottom handlers.
    assert!(
        text.contains("# try#0 {:loc_"),
        "missing inline try start marker:\n{text}"
    );
    assert!(
        text.contains("# end try#0 {:loc_"),
        "missing inline try end marker:\n{text}"
    );
    assert!(
        text.contains("# catchall [try#0] for :loc_") || text.contains("# catch "),
        "missing inline catch handler marker:\n{text}"
    );
    assert!(
        text.contains("# Exception handlers ("),
        "missing exception handlers summary header:\n{text}"
    );
    assert!(
        text.contains(".catchall {:loc_") && text.contains("# try#0"),
        "missing try index on .catchall directive:\n{text}"
    );

    // Exact original word & offset preservation across every method.
    for (index, method) in class.methods.iter().enumerate() {
        let start = listing.methods[index].row;
        let end = listing
            .methods
            .get(index + 1)
            .map_or(listing.len(), |m| m.row);
        let mut words = vec![];
        for n in start..end {
            let line = listing.line(class, n);
            if let Some(pc) = line.pc {
                assert_eq!(pc as usize, words.len());
            }
            words.extend_from_slice(line.words);
        }
        assert_eq!(
            words,
            method
                .code
                .as_ref()
                .map_or(&[][..], |c| &c.instructions[..])
        );
    }
}

#[test]
fn malformed_switch_payload_is_explicitly_identified_and_preserves_raw_words() {
    let intact = fixture("bytecode.dex");
    let class = intact.engine().dex_class("sample.Bytecode").unwrap();
    // Locate the first method containing a packed-switch (0x0100) or sparse-switch (0x0200) payload.
    let (method_idx, method, payload_pc) = class
        .methods
        .iter()
        .enumerate()
        .find_map(|(idx, m)| {
            let code = m.code.as_ref()?;
            let mut pc = 0;
            while pc < code.instructions.len() {
                if matches!(code.instructions[pc], 0x0100 | 0x0200) {
                    return Some((idx, m, pc));
                }
                pc += 1;
            }
            None
        })
        .expect("bytecode.dex should contain a switch payload");
    let code = method.code.as_ref().unwrap();
    let mut bytes = include_bytes!("fixtures/bytecode.dex").to_vec();
    // Corrupt the payload size word (at payload_pc + 1) so the payload overflows the method body.
    let size_byte_offset = code.offset as usize + 16 + (payload_pc + 1) * 2;
    bytes[size_byte_offset] = 0xff;
    bytes[size_byte_offset + 1] = 0x7f;

    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("malformed-switch.dex");
    std::fs::write(&path, bytes).unwrap();
    let project = ProjectSnapshot::open(&path).unwrap();
    let corrupted_class = project.engine().dex_class("sample.Bytecode").unwrap();
    let listing = bytecode::render(&project, "sample.Bytecode", &AtomicBool::new(false)).unwrap();
    assert!(!listing.warnings.is_empty());
    assert!(listing.method_smali(method_idx).is_none());

    let start = listing.methods[method_idx].row;
    let end = listing
        .methods
        .get(method_idx + 1)
        .map_or(listing.len(), |m| m.row);
    let mut lines = Vec::new();
    let mut words = Vec::new();
    for row in start..end {
        let line = listing.line(corrupted_class, row);
        if let Some(pc) = line.pc {
            assert_eq!(pc as usize, words.len());
        }
        words.extend_from_slice(line.words);
        lines.push(line.smali.to_owned());
    }
    let joined = lines.join("\n");
    assert!(joined.contains("# Smali unavailable"), "{joined}");
    assert!(
        joined.contains("# malformed/unsupported raw data"),
        "malformed payload should be explicitly labeled:\n{joined}"
    );
    assert_eq!(
        words,
        corrupted_class.methods[method_idx]
            .code
            .as_ref()
            .unwrap()
            .instructions
    );
}

#[test]
#[ignore = "Set RDX_SMALI_JAR to an Apktool jar containing SmaliBuilder; development check only"]
fn bytecode_assembles_and_round_trips() {
    let jar = std::env::var("RDX_SMALI_JAR").unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let runner = root.join("Assemble.java");
    std::fs::write(
        &runner,
        r#"
import brut.androlib.src.SmaliBuilder;
import brut.directory.ExtFile;
import java.io.File;
class Assemble {
    public static void main(String[] args) throws Exception {
        SmaliBuilder.build(new ExtFile(args[0]), new File(args[1]), 35);
    }
}
"#,
    )
    .unwrap();
    let assemble = |dir: &Path, dex: &Path| {
        let status = std::process::Command::new("java")
            .arg("-cp")
            .arg(&jar)
            .arg(&runner)
            .arg(dir)
            .arg(dex)
            .status()
            .unwrap();
        assert!(status.success());
    };
    let complex = root.join("complex");
    std::fs::create_dir(&complex).unwrap();
    std::fs::write(
        complex.join("Bytecode.smali"),
        include_str!("fixtures/bytecode.smali"),
    )
    .unwrap();
    let input = root.join("complex.dex");
    assemble(&complex, &input);
    let mut projects: Vec<_> = [
        "hello.dex",
        "navigation.dex",
        "metadata-plugins/classes.dex",
        "androguard_context.dex",
    ]
    .into_iter()
    .map(fixture)
    .collect();
    projects.push(ProjectSnapshot::open(&input).unwrap());
    if let Some(path) = std::env::var_os("RDX_SMALI_EXTRA_DEX") {
        projects.push(ProjectSnapshot::open(Path::new(&path)).unwrap());
    }
    for (n, project) in projects.iter().enumerate() {
        let dir = root.join(format!("classes{n}"));
        std::fs::create_dir(&dir).unwrap();
        let dex = root.join(format!("classes{n}.dex"));
        for (i, owner) in project.project().classes.iter().enumerate() {
            let listing = bytecode::render(project, owner, &AtomicBool::new(false)).unwrap();
            let text = listing
                .class_smali()
                .unwrap_or_else(|| panic!("{owner}: {:?}", listing.warnings));
            std::fs::write(dir.join(format!("{i}.smali")), text).unwrap();
        }
        assemble(&dir, &dex);
        let again = ProjectSnapshot::open(&dex).unwrap();
        assert_eq!(project.project().classes, again.project().classes);
        for owner in &project.project().classes {
            let original = bytecode::render(project, owner, &AtomicBool::new(false)).unwrap();
            let rebuilt = bytecode::render(&again, owner, &AtomicBool::new(false)).unwrap();
            assert_eq!(original.class_smali(), rebuilt.class_smali(), "{owner}");
        }
    }
}
