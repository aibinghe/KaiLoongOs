/**
 * Pure-TypeScript Linux Classic Seccomp-BPF (`struct sock_filter`) bytecode generator.
 *
 * Emits 8-byte little-endian BPF instructions (`{ code: uint16, jt: uint8, jf: uint8, k: uint32 }`)
 * ready for injection via `bwrap --seccomp <fd>` on `x64` (`AUDIT_ARCH_X86_64`) and `arm64` (`AUDIT_ARCH_AARCH64`).
 */

export const AUDIT_ARCH_X86_64 = 0xc000003e
export const AUDIT_ARCH_AARCH64 = 0xc00000b7
export const X32_SYSCALL_BIT = 0x40000000

export const SECCOMP_RET_KILL_PROCESS = 0x80000000
export const SECCOMP_RET_KILL_THREAD = 0x00000000
export const SECCOMP_RET_ERRNO = 0x00050000
export const SECCOMP_RET_ALLOW = 0x7fff0000
export const EPERM = 1
export const SECCOMP_RET_ERRNO_EPERM = (SECCOMP_RET_ERRNO | EPERM) >>> 0

export const AF_VSOCK = 40

// Classic BPF opcodes (<linux/bpf_common.h> & <linux/filter.h>)
export const BPF_LD_W_ABS = 0x20 // BPF_LD (0x00) | BPF_W (0x00) | BPF_ABS (0x20)
export const BPF_JMP_JA = 0x05 // BPF_JMP (0x05) | BPF_JA (0x00)
export const BPF_JMP_JEQ_K = 0x15 // BPF_JMP (0x05) | BPF_JEQ (0x10) | BPF_K (0x00)
export const BPF_JMP_JGE_K = 0x35 // BPF_JMP (0x05) | BPF_JGE (0x30) | BPF_K (0x00)
export const BPF_RET_K = 0x06 // BPF_RET (0x06) | BPF_K (0x00)

// Offsets inside Linux `struct seccomp_data` (<linux/seccomp.h>)
export const SECCOMP_DATA_OFFSET_NR = 0
export const SECCOMP_DATA_OFFSET_ARCH = 4
export const SECCOMP_DATA_OFFSET_ARGS0_LO = 16
export const SECCOMP_DATA_SIZE = 64
export const BPF_MAXINSNS = 4096

export type SeccompTargetArch = 'x64' | 'arm64'

export interface BlockedSyscallMap {
  readonly io_uring_setup: number
  readonly io_uring_enter: number
  readonly io_uring_register: number
  readonly ptrace: number
  readonly process_vm_readv: number
  readonly process_vm_writev: number
  readonly kexec_load: number
  readonly kexec_file_load: number
  readonly bpf: number
  readonly userfaultfd: number
  readonly unshare: number
  readonly setns: number
  readonly mount: number
  readonly umount2: number
  readonly pivot_root: number
  readonly open_tree: number
  readonly move_mount: number
  readonly fsmount: number
  readonly init_module: number
  readonly finit_module: number
  readonly delete_module: number
  readonly open_by_handle_at: number
  readonly perf_event_open: number
  readonly add_key: number
  readonly request_key: number
  readonly keyctl: number
  readonly socket: number
}

export const LINUX_SYSCALLS_X64: BlockedSyscallMap = {
  io_uring_setup: 425,
  io_uring_enter: 426,
  io_uring_register: 427,
  ptrace: 101,
  process_vm_readv: 310,
  process_vm_writev: 311,
  kexec_load: 246,
  kexec_file_load: 320,
  bpf: 321,
  userfaultfd: 323,
  unshare: 272,
  setns: 308,
  mount: 165,
  umount2: 166,
  pivot_root: 155,
  open_tree: 428,
  move_mount: 429,
  fsmount: 432,
  init_module: 175,
  finit_module: 313,
  delete_module: 176,
  open_by_handle_at: 304,
  perf_event_open: 298,
  add_key: 248,
  request_key: 249,
  keyctl: 250,
  socket: 41,
} as const

export const LINUX_SYSCALLS_ARM64: BlockedSyscallMap = {
  io_uring_setup: 425,
  io_uring_enter: 426,
  io_uring_register: 427,
  ptrace: 117,
  process_vm_readv: 270,
  process_vm_writev: 271,
  kexec_load: 104,
  kexec_file_load: 294,
  bpf: 280,
  userfaultfd: 282,
  unshare: 97,
  setns: 268,
  mount: 40,
  umount2: 39,
  pivot_root: 41,
  open_tree: 428,
  move_mount: 429,
  fsmount: 432,
  init_module: 105,
  finit_module: 273,
  delete_module: 106,
  open_by_handle_at: 265,
  perf_event_open: 241,
  add_key: 217,
  request_key: 218,
  keyctl: 219,
  socket: 198,
} as const

export interface SockFilterInstruction {
  code: number
  jt: number
  jf: number
  k: number
}

export interface SeccompBpfOptions {
  arch?: SeccompTargetArch
  blockVsock?: boolean
  archMismatchAction?: 'kill' | 'errno'
}

export function isSeccompArchSupported(arch: string = process.arch): arch is SeccompTargetArch {
  return arch === 'x64' || arch === 'arm64'
}

type SymbolicInsn =
  | { kind: 'stmt'; code: number; k: number; label?: string }
  | { kind: 'jump'; code: number; k: number; jtLabel: string; jfLabel: string; label?: string }

function assembleBpf(program: readonly SymbolicInsn[]): Buffer {
  const labels = new Map<string, number>()
  for (let idx = 0; idx < program.length; idx += 1) {
    const label = program[idx]!.label
    if (label) {
      if (labels.has(label)) {
        throw new Error(`Duplicate BPF label: ${label}`)
      }
      labels.set(label, idx)
    }
  }

  const resolveJumpDelta = (fromIdx: number, targetLabel: string): number => {
    const targetIdx = targetLabel === 'NEXT' ? fromIdx + 1 : labels.get(targetLabel)
    if (targetIdx === undefined) {
      throw new Error(`Unresolved BPF label: ${targetLabel}`)
    }
    const delta = targetIdx - (fromIdx + 1)
    if (delta < 0 || delta > 255) {
      throw new Error(`BPF relative jump out of uint8 bounds (${delta}) from ${fromIdx} to ${targetLabel}`)
    }
    return delta
  }

  const out = Buffer.alloc(program.length * 8)
  for (let idx = 0; idx < program.length; idx += 1) {
    const insn = program[idx]!
    const offset = idx * 8
    const jt = insn.kind === 'jump' ? resolveJumpDelta(idx, insn.jtLabel) : 0
    const jf = insn.kind === 'jump' ? resolveJumpDelta(idx, insn.jfLabel) : 0
    out.writeUInt16LE(insn.code & 0xffff, offset)
    out.writeUInt8(jt & 0xff, offset + 2)
    out.writeUInt8(jf & 0xff, offset + 3)
    out.writeUInt32LE(insn.k >>> 0, offset + 4)
  }
  return out
}

export function compileSeccompBpf(options: SeccompBpfOptions = {}): Buffer {
  const arch = options.arch ?? (process.arch as SeccompTargetArch)
  if (!isSeccompArchSupported(arch)) {
    throw new Error(`Unsupported Seccomp-BPF architecture "${arch}" (expected "x64" or "arm64")`)
  }

  const blockVsock = options.blockVsock ?? true
  const archMagic = arch === 'x64' ? AUDIT_ARCH_X86_64 : AUDIT_ARCH_AARCH64
  const syscalls = arch === 'x64' ? LINUX_SYSCALLS_X64 : LINUX_SYSCALLS_ARM64
  const mismatchRet = options.archMismatchAction === 'errno'
    ? SECCOMP_RET_ERRNO_EPERM
    : SECCOMP_RET_KILL_PROCESS

  const unconditionalBlocked: readonly number[] = [
    syscalls.io_uring_setup,
    syscalls.io_uring_enter,
    syscalls.io_uring_register,
    syscalls.ptrace,
    syscalls.process_vm_readv,
    syscalls.process_vm_writev,
    syscalls.kexec_load,
    syscalls.kexec_file_load,
    syscalls.bpf,
    syscalls.userfaultfd,
    // Nested userns & mount-namespace escape surface
    syscalls.unshare,
    syscalls.setns,
    syscalls.mount,
    syscalls.umount2,
    syscalls.pivot_root,
    syscalls.open_tree,
    syscalls.move_mount,
    syscalls.fsmount,
    // Kernel module & host escape / keyring attack surface
    syscalls.init_module,
    syscalls.finit_module,
    syscalls.delete_module,
    syscalls.open_by_handle_at,
    syscalls.perf_event_open,
    syscalls.add_key,
    syscalls.request_key,
    syscalls.keyctl,
  ]

  const insns: SymbolicInsn[] = [
    // 1. Validate seccomp_data.arch
    { kind: 'stmt', code: BPF_LD_W_ABS, k: SECCOMP_DATA_OFFSET_ARCH },
    { kind: 'jump', code: BPF_JMP_JEQ_K, k: archMagic, jtLabel: 'LOAD_NR', jfLabel: 'ARCH_MISMATCH' },
    { kind: 'stmt', code: BPF_RET_K, k: mismatchRet, label: 'ARCH_MISMATCH' },

    // 2. Load seccomp_data.nr
    { kind: 'stmt', code: BPF_LD_W_ABS, k: SECCOMP_DATA_OFFSET_NR, label: 'LOAD_NR' },
  ]

  // Reject x32 ABI syscalls (__X32_SYSCALL_BIT) on x86_64 to prevent syscall table confusion
  if (arch === 'x64') {
    insns.push({
      kind: 'jump',
      code: BPF_JMP_JGE_K,
      k: X32_SYSCALL_BIT,
      jtLabel: 'DENY_EPERM',
      jfLabel: 'NEXT',
    })
  }

  // 3. Block dangerous kernel attack-surface syscalls with EPERM
  for (const nr of unconditionalBlocked) {
    insns.push({
      kind: 'jump',
      code: BPF_JMP_JEQ_K,
      k: nr,
      jtLabel: 'DENY_EPERM',
      jfLabel: 'NEXT',
    })
  }

  // 4. Conditionally block socket(AF_VSOCK, ...) to prevent host/hypervisor VSOCK escape
  if (blockVsock) {
    insns.push(
      {
        kind: 'jump',
        code: BPF_JMP_JEQ_K,
        k: syscalls.socket,
        jtLabel: 'CHECK_VSOCK_DOMAIN',
        jfLabel: 'ALLOW',
      },
      // Load low 32 bits of args[0] (`int domain`), matching Linux kernel 32-bit int truncation
      {
        kind: 'stmt',
        code: BPF_LD_W_ABS,
        k: SECCOMP_DATA_OFFSET_ARGS0_LO,
        label: 'CHECK_VSOCK_DOMAIN',
      },
      {
        kind: 'jump',
        code: BPF_JMP_JEQ_K,
        k: AF_VSOCK,
        jtLabel: 'DENY_EPERM',
        jfLabel: 'ALLOW',
      },
    )
  }

  // 5. Default allow & shared EPERM return block
  insns.push(
    { kind: 'stmt', code: BPF_RET_K, k: SECCOMP_RET_ALLOW, label: 'ALLOW' },
    { kind: 'stmt', code: BPF_RET_K, k: SECCOMP_RET_ERRNO_EPERM, label: 'DENY_EPERM' },
  )

  return assembleBpf(insns)
}
