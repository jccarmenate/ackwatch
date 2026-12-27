//! What Windows does with the program before its first line runs.

use std::fs;

/// `LOAD_LIBRARY_SEARCH_SYSTEM32`
const SYSTEM_ONLY: u16 = 0x800;

#[test]
fn it_needs_nothing_installed_nor_looks_for_libraries_next_to_it() {
    let program = fs::read(env!("CARGO_BIN_EXE_net-controller")).unwrap();
    let needs = |name: &[u8]| program.windows(name.len()).any(|text| text == name);
    assert!(needs(b"opengl32.dll"), "the names can be read");
    // It comes with Visual C++, not with Windows.
    assert!(!needs(b"VCRUNTIME140"));
    assert_eq!(library_flags(&program), SYSTEM_ONLY);
}

/// `DependentLoadFlags`, from the load configuration of a 64-bit program.
fn library_flags(program: &[u8]) -> u16 {
    let short = |at: usize| u16::from_le_bytes(program[at..at + 2].try_into().unwrap());
    let long = |at: usize| u32::from_le_bytes(program[at..at + 4].try_into().unwrap()) as usize;
    let header = long(0x3c);
    let optional = header + 24;
    let sections = optional + usize::from(short(header + 20));
    let config = long(optional + 192);
    let offset = (0..usize::from(short(header + 6)))
        .map(|n| sections + 40 * n)
        .map(|at| (long(at + 8), long(at + 12), long(at + 20)))
        .find(|(size, start, _)| (*start..start + size).contains(&config))
        .map(|(_, start, raw)| config - start + raw);
    short(offset.unwrap() + 78)
}
