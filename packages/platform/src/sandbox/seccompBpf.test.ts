import { describe, expect, it } from 'vitest'
import {
  AF_VSOCK,
  AUDIT_ARCH_AARCH64,
  AUDIT_ARCH_X86_64,
  BPF_JMP_JA,
  BPF_JMP_JEQ_K,
  BPF_JMP_JGE_K,
  BPF_LD_W_ABS,
  BPF_MAXINSNS,
  BPF_RET_K,
  compileSeccompBpf,
  LINUX_SYSCALLS_ARM64,
  LINUX_SYSCALLS_X64,
  SECCOMP_DATA_OFFSET_ARCH,
  SECCOMP_DATA_OFFSET_NR,
  SECCOMP_DATA_SIZE,
  SECCOMP_RET_ALLOW,
  SECCOMP_RET_ERRNO_EPERM,
  SECCOMP_RET_KILL_PROCESS,
  type SockFilterInstruction,
  X32_SYSCALL_BIT,
} from './seccompBpf'

interface SeccompSimulationInput {
  nr: number
  arch: number
  instructionPointer?: bigint
  args?: readonly (number | bigint)[]
}

function decodeSeccompBpfInstructions(bytecode: Buffer): SockFilterInstruction[] {
  if (bytecode.length === 0 || bytecode.length % 8 !== 0) {
    throw new Error(`Invalid BPF bytecode length ${bytecode.length} (must be a positive multiple of 8 bytes)`)
  }
  const count = bytecode.length / 8
  const instructions: SockFilterInstruction[] = []
  for (let i = 0; i < count; i += 1) {
    const off = i * 8
    instructions.push({
      code: bytecode.readUInt16LE(off),
      jt: bytecode.readUInt8(off + 2),
      jf: bytecode.readUInt8(off + 3),
      k: bytecode.readUInt32LE(off + 4),
    })
  }
  return instructions
}

function validateSeccompBpfProgram(bytecode: Buffer): { valid: boolean; reason?: string; instructionCount: number } {
  if (bytecode.length === 0 || bytecode.length % 8 !== 0) {
    return { valid: false, reason: `Bytecode length (${bytecode.length}) is not a positive multiple of 8`, instructionCount: 0 }
  }
  const insns = decodeSeccompBpfInstructions(bytecode)
  if (insns.length > BPF_MAXINSNS) {
    return { valid: false, reason: `Instruction count (${insns.length}) exceeds BPF_MAXINSNS (${BPF_MAXINSNS})`, instructionCount: insns.length }
  }

  for (let pc = 0; pc < insns.length; pc += 1) {
    const insn = insns[pc]!
    if (insn.code === BPF_LD_W_ABS) {
      if (insn.k % 4 !== 0 || insn.k >= SECCOMP_DATA_SIZE) {
        return { valid: false, reason: `Invalid seccomp_data load offset ${insn.k} at pc=${pc}`, instructionCount: insns.length }
      }
    } else if (insn.code === BPF_JMP_JEQ_K || insn.code === BPF_JMP_JGE_K) {
      const trueTarget = pc + 1 + insn.jt
      const falseTarget = pc + 1 + insn.jf
      if (trueTarget >= insns.length || falseTarget >= insns.length) {
        return {
          valid: false,
          reason: `Out-of-bounds jump target at pc=${pc} (jt->${trueTarget}, jf->${falseTarget}, len=${insns.length})`,
          instructionCount: insns.length,
        }
      }
    } else if (insn.code === BPF_JMP_JA) {
      const target = pc + 1 + insn.k
      if (target >= insns.length) {
        return { valid: false, reason: `Out-of-bounds unconditional jump at pc=${pc} (->${target})`, instructionCount: insns.length }
      }
    } else if (insn.code === BPF_RET_K) {
      // Valid return instruction
    } else {
      return { valid: false, reason: `Unsupported classic BPF opcode 0x${insn.code.toString(16)} at pc=${pc}`, instructionCount: insns.length }
    }
  }

  const last = insns[insns.length - 1]!
  if (last.code !== BPF_RET_K) {
    return { valid: false, reason: 'Final BPF instruction must be BPF_RET_K', instructionCount: insns.length }
  }
  return { valid: true, instructionCount: insns.length }
}

function simulateSeccompBpf(bytecode: Buffer, input: SeccompSimulationInput): number {
  const check = validateSeccompBpfProgram(bytecode)
  if (!check.valid) {
    throw new Error(`Invalid Seccomp-BPF program: ${check.reason}`)
  }
  const data = Buffer.alloc(SECCOMP_DATA_SIZE)
  data.writeInt32LE(input.nr | 0, SECCOMP_DATA_OFFSET_NR)
  data.writeUInt32LE(input.arch >>> 0, SECCOMP_DATA_OFFSET_ARCH)
  data.writeBigUInt64LE(input.instructionPointer ?? 0n, 8)
  const args = input.args ?? []
  for (let i = 0; i < Math.min(6, args.length); i += 1) {
    const raw = args[i]!
    const asBig = typeof raw === 'bigint' ? BigInt.asUintN(64, raw) : BigInt(raw >>> 0)
    data.writeBigUInt64LE(asBig, 16 + i * 8)
  }

  const insns = decodeSeccompBpfInstructions(bytecode)
  let accumulator = 0
  let pc = 0
  while (pc < insns.length) {
    const insn = insns[pc]!
    switch (insn.code) {
      case BPF_LD_W_ABS:
        accumulator = data.readUInt32LE(insn.k)
        pc += 1
        break
      case BPF_JMP_JA:
        pc = pc + 1 + insn.k
        break
      case BPF_JMP_JEQ_K:
        pc = pc + 1 + ((accumulator >>> 0) === (insn.k >>> 0) ? insn.jt : insn.jf)
        break
      case BPF_JMP_JGE_K:
        pc = pc + 1 + ((accumulator >>> 0) >= (insn.k >>> 0) ? insn.jt : insn.jf)
        break
      case BPF_RET_K:
        return insn.k >>> 0
      default:
        throw new Error(`Unsupported BPF opcode 0x${insn.code.toString(16)}`)
    }
  }
  throw new Error('Seccomp-BPF execution fell off end of program without return')
}

describe('Linux Inline Seccomp-BPF Bytecode Generator', () => {
  it('emits valid 8-byte little-endian sock_filter frames for x64 and arm64 with legal jump offsets', () => {
    const x64Prog = compileSeccompBpf({ arch: 'x64', blockVsock: true })
    const arm64Prog = compileSeccompBpf({ arch: 'arm64', blockVsock: true })

    expect(x64Prog.length % 8).toBe(0)
    expect(arm64Prog.length % 8).toBe(0)

    const x64Valid = validateSeccompBpfProgram(x64Prog)
    const arm64Valid = validateSeccompBpfProgram(arm64Prog)
    expect(x64Valid).toEqual({ valid: true, instructionCount: x64Prog.length / 8 })
    expect(arm64Valid).toEqual({ valid: true, instructionCount: arm64Prog.length / 8 })

    const x64Insns = decodeSeccompBpfInstructions(x64Prog)
    const arm64Insns = decodeSeccompBpfInstructions(arm64Prog)
    expect(x64Insns[1]?.k).toBe(AUDIT_ARCH_X86_64)
    expect(arm64Insns[1]?.k).toBe(AUDIT_ARCH_AARCH64)
  })

  it('rejects foreign syscall architectures and x86_64 x32 ABI syscalls', () => {
    const x64Kill = compileSeccompBpf({ arch: 'x64', blockVsock: true })
    const x64Errno = compileSeccompBpf({ arch: 'x64', blockVsock: true, archMismatchAction: 'errno' })
    const arm64Kill = compileSeccompBpf({ arch: 'arm64', blockVsock: true })

    // ia32 (0x40000003) or arm64 on x64 filter -> killed / EPERM
    expect(simulateSeccompBpf(x64Kill, { arch: 0x40000003, nr: 1 })).toBe(SECCOMP_RET_KILL_PROCESS)
    expect(simulateSeccompBpf(x64Errno, { arch: AUDIT_ARCH_AARCH64, nr: 1 })).toBe(SECCOMP_RET_ERRNO_EPERM)
    expect(simulateSeccompBpf(arm64Kill, { arch: AUDIT_ARCH_X86_64, nr: 64 })).toBe(SECCOMP_RET_KILL_PROCESS)

    // x32 syscall bit on x86_64 -> EPERM
    expect(simulateSeccompBpf(x64Kill, { arch: AUDIT_ARCH_X86_64, nr: X32_SYSCALL_BIT | 1 })).toBe(SECCOMP_RET_ERRNO_EPERM)
  })

  it('returns SECCOMP_RET_ERRNO | EPERM for io_uring, ptrace, nested userns/mount, module, keyring, and kernel-escape syscalls on both architectures', () => {
    const x64Prog = compileSeccompBpf({ arch: 'x64', blockVsock: true })
    const arm64Prog = compileSeccompBpf({ arch: 'arm64', blockVsock: true })

    const blockedNames = [
      'io_uring_setup',
      'io_uring_enter',
      'io_uring_register',
      'ptrace',
      'process_vm_readv',
      'process_vm_writev',
      'kexec_load',
      'kexec_file_load',
      'bpf',
      'userfaultfd',
      'unshare',
      'setns',
      'mount',
      'umount2',
      'pivot_root',
      'open_tree',
      'move_mount',
      'fsmount',
      'init_module',
      'finit_module',
      'delete_module',
      'open_by_handle_at',
      'perf_event_open',
      'add_key',
      'request_key',
      'keyctl',
    ] as const

    for (const name of blockedNames) {
      expect(
        simulateSeccompBpf(x64Prog, { arch: AUDIT_ARCH_X86_64, nr: LINUX_SYSCALLS_X64[name] }),
        `x64 ${name}`,
      ).toBe(SECCOMP_RET_ERRNO_EPERM)

      expect(
        simulateSeccompBpf(arm64Prog, { arch: AUDIT_ARCH_AARCH64, nr: LINUX_SYSCALLS_ARM64[name] }),
        `arm64 ${name}`,
      ).toBe(SECCOMP_RET_ERRNO_EPERM)
    }

    // Standard syscalls (read=0/63, write=1/64, openat=257/56, execve=59/221) remain allowed
    for (const safeNr of [0, 1, 9, 59, 257]) {
      expect(simulateSeccompBpf(x64Prog, { arch: AUDIT_ARCH_X86_64, nr: safeNr })).toBe(SECCOMP_RET_ALLOW)
    }
    for (const safeNr of [56, 63, 64, 221, 222]) {
      expect(simulateSeccompBpf(arm64Prog, { arch: AUDIT_ARCH_AARCH64, nr: safeNr })).toBe(SECCOMP_RET_ALLOW)
    }
  })

  it('blocks socket(AF_VSOCK) when blockVsock=true (including high-bit register smuggling) and allows other socket families', () => {
    const x64Blocked = compileSeccompBpf({ arch: 'x64', blockVsock: true })
    const arm64Blocked = compileSeccompBpf({ arch: 'arm64', blockVsock: true })
    const x64Open = compileSeccompBpf({ arch: 'x64', blockVsock: false })

    // AF_VSOCK (40) -> EPERM when blockVsock=true
    expect(
      simulateSeccompBpf(x64Blocked, { arch: AUDIT_ARCH_X86_64, nr: LINUX_SYSCALLS_X64.socket, args: [AF_VSOCK, 1, 0] }),
    ).toBe(SECCOMP_RET_ERRNO_EPERM)
    expect(
      simulateSeccompBpf(arm64Blocked, { arch: AUDIT_ARCH_AARCH64, nr: LINUX_SYSCALLS_ARM64.socket, args: [AF_VSOCK, 1, 0] }),
    ).toBe(SECCOMP_RET_ERRNO_EPERM)

    // Upper 32-bit register smuggling ((1n << 32n) | 40n) still truncated to AF_VSOCK by kernel int -> must also return EPERM
    expect(
      simulateSeccompBpf(x64Blocked, {
        arch: AUDIT_ARCH_X86_64,
        nr: LINUX_SYSCALLS_X64.socket,
        args: [(1n << 32n) | BigInt(AF_VSOCK), 1, 0],
      }),
    ).toBe(SECCOMP_RET_ERRNO_EPERM)

    // AF_UNIX (1), AF_INET (2), AF_INET6 (10) -> ALLOW
    for (const domain of [1, 2, 10]) {
      expect(
        simulateSeccompBpf(x64Blocked, { arch: AUDIT_ARCH_X86_64, nr: LINUX_SYSCALLS_X64.socket, args: [domain, 1, 0] }),
      ).toBe(SECCOMP_RET_ALLOW)
      expect(
        simulateSeccompBpf(arm64Blocked, { arch: AUDIT_ARCH_AARCH64, nr: LINUX_SYSCALLS_ARM64.socket, args: [domain, 1, 0] }),
      ).toBe(SECCOMP_RET_ALLOW)
    }

    // When blockVsock=false, AF_VSOCK is allowed
    expect(
      simulateSeccompBpf(x64Open, { arch: AUDIT_ARCH_X86_64, nr: LINUX_SYSCALLS_X64.socket, args: [AF_VSOCK, 1, 0] }),
    ).toBe(SECCOMP_RET_ALLOW)
  })
})
