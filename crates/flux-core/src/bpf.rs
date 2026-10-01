//! eBPF instruction encoding and a label-resolving assembler.
//!
//! Flux carries one small eBPF program ([`crate::steer`]). It is assembled
//! here, in the daemon, at start: there is no compiler in the build, no ELF
//! object in the ZIP, no relocation pass and no BTF, so the instructions that
//! reach the verifier are exactly the ones a reviewer reads in this crate.
//!
//! Only the instructions that program uses exist. A jump names a [`Label`],
//! never an offset, and [`Assembler::finish`] refuses a program whose labels
//! are not all bound exactly once — a miscounted jump cannot be written.

/// A register. `R10` is the read-only frame pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Reg {
    /// Return value of a helper call and of the program.
    R0 = 0,
    /// First argument; the program's context on entry.
    R1 = 1,
    /// Second argument.
    R2 = 2,
    /// Third argument.
    R3 = 3,
    /// Fourth argument.
    R4 = 4,
    /// Fifth argument.
    R5 = 5,
    /// Callee-saved.
    R6 = 6,
    /// Callee-saved.
    R7 = 7,
    /// Callee-saved.
    R8 = 8,
    /// Callee-saved.
    R9 = 9,
    /// Frame pointer: the stack grows down from here.
    R10 = 10,
}

/// The frame pointer under its conventional name.
pub const FP: Reg = Reg::R10;

/// Kernel helpers the steering program calls (`enum bpf_func_id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Helper {
    /// `void *bpf_map_lookup_elem(map, key)`.
    MapLookupElem = 1,
    /// `long bpf_sk_release(sock)`.
    SkRelease = 86,
    /// `long bpf_sk_assign(ctx, sock, flags)`.
    SkAssign = 124,
}

/// One instruction, field for field `struct bpf_insn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insn {
    /// Opcode: class, size or operation, and source.
    pub code: u8,
    /// Destination register.
    pub dst: u8,
    /// Source register, or a pseudo source for `LD_IMM64`.
    pub src: u8,
    /// Signed offset: a memory displacement or a jump distance.
    pub off: i16,
    /// Signed immediate.
    pub imm: i32,
}

impl Insn {
    /// Encoded size in bytes.
    pub const SIZE: usize = 8;

    /// The eight bytes the kernel reads.
    ///
    /// The two registers share one byte as C bit-fields, so their order
    /// follows the host's bit-field order as well as its byte order. The
    /// program is assembled on the machine that loads it.
    pub fn encode(self) -> [u8; Self::SIZE] {
        let regs = if cfg!(target_endian = "little") {
            self.dst | (self.src << 4)
        } else {
            (self.dst << 4) | self.src
        };
        let off = self.off.to_ne_bytes();
        let imm = self.imm.to_ne_bytes();
        [
            self.code, regs, off[0], off[1], imm[0], imm[1], imm[2], imm[3],
        ]
    }
}

/// Serialises a program for `BPF_PROG_LOAD`.
pub fn encode(program: &[Insn]) -> Vec<u8> {
    program.iter().flat_map(|insn| insn.encode()).collect()
}

// Instruction classes.
const BPF_LD: u8 = 0x00;
const BPF_LDX: u8 = 0x01;
const BPF_STX: u8 = 0x03;
const BPF_JMP: u8 = 0x05;
const BPF_JMP32: u8 = 0x06;
const BPF_ALU64: u8 = 0x07;
// Load/store width and mode.
const BPF_W: u8 = 0x00;
const BPF_DW: u8 = 0x18;
const BPF_IMM: u8 = 0x00;
const BPF_MEM: u8 = 0x60;
// Arithmetic.
const BPF_ADD: u8 = 0x00;
const BPF_AND: u8 = 0x50;
const BPF_MOV: u8 = 0xb0;
// Operand source.
const BPF_K: u8 = 0x00;
const BPF_X: u8 = 0x08;
// Jumps.
const BPF_JA: u8 = 0x00;
const BPF_JEQ: u8 = 0x10;
const BPF_JNE: u8 = 0x50;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;
/// `src` of an `LD_IMM64` whose immediate is a map file descriptor.
const BPF_PSEUDO_MAP_FD: u8 = 1;

/// A jump target. Created by [`Assembler::label`], placed by
/// [`Assembler::bind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Label(usize);

/// Why a program could not be finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsmError {
    /// A jump names a label that was never bound.
    Unbound(Label),
    /// A label was bound twice.
    Rebound(Label),
    /// A jump is further than a signed 16-bit offset reaches.
    TooFar {
        /// Index of the jump instruction.
        from: usize,
        /// Index of its target.
        to: usize,
    },
    /// The last instruction is not `exit`: execution would run off the end.
    NoExit,
}

impl std::fmt::Display for AsmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unbound(label) => write!(f, "label {} is used but never bound", label.0),
            Self::Rebound(label) => write!(f, "label {} is bound twice", label.0),
            Self::TooFar { from, to } => {
                write!(f, "jump at {from} cannot reach instruction {to}")
            }
            Self::NoExit => f.write_str("program does not end in exit"),
        }
    }
}

/// Builds one program front to back.
#[derive(Debug, Default)]
pub struct Assembler {
    insns: Vec<Insn>,
    /// Instruction index of each label, once bound.
    bound: Vec<Option<usize>>,
    /// Jumps waiting for their label: (instruction index, label).
    jumps: Vec<(usize, Label)>,
    error: Option<AsmError>,
}

impl Assembler {
    /// An empty program.
    pub fn new() -> Self {
        Self::default()
    }

    /// A fresh, unbound label.
    pub fn label(&mut self) -> Label {
        self.bound.push(None);
        Label(self.bound.len() - 1)
    }

    /// Places `label` before the next instruction.
    pub fn bind(&mut self, label: Label) {
        if self.bound[label.0].replace(self.insns.len()).is_some() {
            self.error.get_or_insert(AsmError::Rebound(label));
        }
    }

    fn emit(&mut self, code: u8, dst: Reg, src: u8, off: i16, imm: i32) {
        self.insns.push(Insn {
            code,
            dst: dst as u8,
            src,
            off,
            imm,
        });
    }

    fn jump(&mut self, code: u8, reg: Reg, imm: i32, target: Label) {
        self.jumps.push((self.insns.len(), target));
        self.emit(code, reg, 0, 0, imm);
    }

    /// `dst = src`.
    pub fn mov(&mut self, dst: Reg, src: Reg) {
        self.emit(BPF_ALU64 | BPF_MOV | BPF_X, dst, src as u8, 0, 0);
    }

    /// `dst = imm`, sign-extended to 64 bits.
    pub fn mov_imm(&mut self, dst: Reg, imm: i32) {
        self.emit(BPF_ALU64 | BPF_MOV | BPF_K, dst, 0, 0, imm);
    }

    /// `dst += imm`.
    pub fn add_imm(&mut self, dst: Reg, imm: i32) {
        self.emit(BPF_ALU64 | BPF_ADD | BPF_K, dst, 0, 0, imm);
    }

    /// `dst &= imm`.
    pub fn and_imm(&mut self, dst: Reg, imm: i32) {
        self.emit(BPF_ALU64 | BPF_AND | BPF_K, dst, 0, 0, imm);
    }

    /// `dst = *(u32 *)(base + off)`.
    pub fn load32(&mut self, dst: Reg, base: Reg, off: i16) {
        self.emit(BPF_LDX | BPF_MEM | BPF_W, dst, base as u8, off, 0);
    }

    /// `dst = *(u64 *)(base + off)`.
    pub fn load64(&mut self, dst: Reg, base: Reg, off: i16) {
        self.emit(BPF_LDX | BPF_MEM | BPF_DW, dst, base as u8, off, 0);
    }

    /// `*(u32 *)(base + off) = src`.
    pub fn store32(&mut self, base: Reg, off: i16, src: Reg) {
        self.emit(BPF_STX | BPF_MEM | BPF_W, base, src as u8, off, 0);
    }

    /// `*(u64 *)(base + off) = src`.
    pub fn store64(&mut self, base: Reg, off: i16, src: Reg) {
        self.emit(BPF_STX | BPF_MEM | BPF_DW, base, src as u8, off, 0);
    }

    /// `dst = &map`, where `fd` is a map descriptor open in the loading
    /// process. The kernel swaps the descriptor for the map's address while it
    /// verifies the program, so `fd` only has to live until the load returns.
    pub fn map(&mut self, dst: Reg, fd: i32) {
        self.emit(BPF_LD | BPF_IMM | BPF_DW, dst, BPF_PSEUDO_MAP_FD, 0, fd);
        // A 64-bit immediate occupies two slots; the second carries the upper
        // half and is otherwise zero.
        self.insns.push(Insn {
            code: 0,
            dst: 0,
            src: 0,
            off: 0,
            imm: 0,
        });
    }

    /// Calls a kernel helper. Arguments are in `R1`–`R5`, the result in `R0`,
    /// and `R1`–`R5` are clobbered.
    pub fn call(&mut self, helper: Helper) {
        self.emit(BPF_JMP | BPF_CALL, Reg::R0, 0, 0, helper as i32);
    }

    /// Returns `R0`.
    pub fn exit(&mut self) {
        self.emit(BPF_JMP | BPF_EXIT, Reg::R0, 0, 0, 0);
    }

    /// Unconditional jump.
    pub fn ja(&mut self, target: Label) {
        self.jump(BPF_JMP | BPF_JA, Reg::R0, 0, target);
    }

    /// Jumps when the low 32 bits of `reg` equal `imm`.
    ///
    /// Value compares are 32-bit on purpose: a 64-bit compare sign-extends
    /// its immediate, so a word with the top bit set — half of all address
    /// words — would never compare equal to a register that was loaded
    /// zero-extended.
    pub fn jeq32(&mut self, reg: Reg, imm: u32, target: Label) {
        self.jump(BPF_JMP32 | BPF_JEQ | BPF_K, reg, imm as i32, target);
    }

    /// Jumps when the low 32 bits of `reg` differ from `imm`.
    pub fn jne32(&mut self, reg: Reg, imm: u32, target: Label) {
        self.jump(BPF_JMP32 | BPF_JNE | BPF_K, reg, imm as i32, target);
    }

    /// Jumps when the pointer in `reg` is NULL. Pointer tests stay 64-bit:
    /// the verifier only narrows `*_OR_NULL` on a full-width compare.
    pub fn jnull(&mut self, reg: Reg, target: Label) {
        self.jump(BPF_JMP | BPF_JEQ | BPF_K, reg, 0, target);
    }

    /// Jumps when the pointer in `reg` is not NULL.
    pub fn jnonnull(&mut self, reg: Reg, target: Label) {
        self.jump(BPF_JMP | BPF_JNE | BPF_K, reg, 0, target);
    }

    /// Resolves every jump and returns the program.
    pub fn finish(mut self) -> Result<Vec<Insn>, AsmError> {
        if let Some(error) = self.error {
            return Err(error);
        }
        if self.insns.last().map(|insn| insn.code) != Some(BPF_JMP | BPF_EXIT) {
            return Err(AsmError::NoExit);
        }
        for &(from, label) in &self.jumps {
            let to = self.bound[label.0].ok_or(AsmError::Unbound(label))?;
            // Relative to the instruction after the jump.
            let distance = to as i64 - from as i64 - 1;
            self.insns[from].off =
                i16::try_from(distance).map_err(|_| AsmError::TooFar { from, to })?;
        }
        Ok(self.insns)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opcodes_match_the_kernel_uapi() {
        let mut asm = Assembler::new();
        let end = asm.label();
        asm.mov(Reg::R6, Reg::R1);
        asm.mov_imm(Reg::R0, 1);
        asm.add_imm(Reg::R2, -4);
        asm.and_imm(Reg::R1, 0xff);
        asm.load32(Reg::R1, Reg::R6, 8);
        asm.load64(Reg::R1, Reg::R0, 0);
        asm.store32(FP, -4, Reg::R8);
        asm.store64(Reg::R0, 0, Reg::R1);
        asm.call(Helper::MapLookupElem);
        asm.jeq32(Reg::R1, 2, end);
        asm.jne32(Reg::R1, 10, end);
        asm.jnull(Reg::R0, end);
        asm.jnonnull(Reg::R0, end);
        asm.ja(end);
        asm.bind(end);
        asm.exit();
        let codes: Vec<u8> = asm
            .finish()
            .expect("assembles")
            .iter()
            .map(|insn| insn.code)
            .collect();
        // The byte values of include/uapi/linux/bpf.h and bpf_common.h, as
        // `bpftool prog dump xlated opcodes` prints them.
        assert_eq!(
            codes,
            [
                0xbf, 0xb7, 0x07, 0x57, 0x61, 0x79, 0x63, 0x7b, 0x85, 0x16, 0x56, 0x15, 0x55, 0x05,
                0x95
            ]
        );
    }

    #[test]
    fn helper_ids_match_the_kernel_uapi() {
        assert_eq!(Helper::MapLookupElem as i32, 1);
        assert_eq!(Helper::SkRelease as i32, 86);
        assert_eq!(Helper::SkAssign as i32, 124);
    }

    #[test]
    fn an_instruction_is_eight_bytes_in_struct_order() {
        let insn = Insn {
            code: 0x63,
            dst: 10,
            src: 8,
            off: -4,
            imm: 0x1234_5678,
        };
        let bytes = insn.encode();
        assert_eq!(bytes[0], 0x63);
        if cfg!(target_endian = "little") {
            assert_eq!(bytes[1], 0x8a, "dst is the low nibble, src the high");
            assert_eq!(&bytes[2..4], &[0xfc, 0xff]);
            assert_eq!(&bytes[4..], &[0x78, 0x56, 0x34, 0x12]);
        }
        assert_eq!(encode(&[insn, insn]).len(), 2 * Insn::SIZE);
    }

    #[test]
    fn jumps_are_relative_to_the_next_instruction() {
        let mut asm = Assembler::new();
        let back = asm.label();
        let forward = asm.label();
        asm.bind(back);
        asm.mov_imm(Reg::R0, 0); // 0
        asm.ja(forward); // 1 -> 4
        asm.mov_imm(Reg::R0, 1); // 2
        asm.ja(back); // 3 -> 0
        asm.bind(forward);
        asm.exit(); // 4
        let program = asm.finish().expect("assembles");
        assert_eq!(program[1].off, 2);
        assert_eq!(program[3].off, -4);
    }

    #[test]
    fn a_map_reference_takes_two_slots_and_jumps_count_both() {
        let mut asm = Assembler::new();
        let end = asm.label();
        asm.ja(end); // 0 -> 3
        asm.map(Reg::R1, 7); // 1, 2
        asm.bind(end);
        asm.exit(); // 3
        let program = asm.finish().expect("assembles");
        assert_eq!(program.len(), 4);
        assert_eq!(program[0].off, 2);
        assert_eq!(
            (program[1].code, program[1].src, program[1].imm),
            (0x18, 1, 7)
        );
        assert_eq!(
            program[2],
            Insn {
                code: 0,
                dst: 0,
                src: 0,
                off: 0,
                imm: 0
            }
        );
    }

    #[test]
    fn an_unbound_label_is_refused() {
        let mut asm = Assembler::new();
        let nowhere = asm.label();
        asm.ja(nowhere);
        asm.exit();
        assert_eq!(asm.finish(), Err(AsmError::Unbound(nowhere)));
    }

    #[test]
    fn a_label_bound_twice_is_refused() {
        let mut asm = Assembler::new();
        let twice = asm.label();
        asm.bind(twice);
        asm.mov_imm(Reg::R0, 0);
        asm.bind(twice);
        asm.exit();
        assert_eq!(asm.finish(), Err(AsmError::Rebound(twice)));
    }

    #[test]
    fn a_program_must_end_in_exit() {
        let mut asm = Assembler::new();
        asm.mov_imm(Reg::R0, 1);
        assert_eq!(asm.finish(), Err(AsmError::NoExit));
        assert_eq!(Assembler::new().finish(), Err(AsmError::NoExit));
    }

    #[test]
    fn a_jump_out_of_reach_is_refused() {
        let mut asm = Assembler::new();
        let far = asm.label();
        asm.ja(far);
        for _ in 0..40_000 {
            asm.mov_imm(Reg::R0, 0);
        }
        asm.bind(far);
        asm.exit();
        assert_eq!(
            asm.finish(),
            Err(AsmError::TooFar {
                from: 0,
                to: 40_001
            })
        );
    }
}
