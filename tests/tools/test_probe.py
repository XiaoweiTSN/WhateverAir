"""The checker must reject minimal examples of known violations."""
import unittest

from tools.vendors.mediatek import mt7922
from tools.apple import probe, probe_audit as audit


def program(first="pushq %rbp"):
    lines = []
    for i, name in enumerate(sorted(audit.FUNCTIONS)):
        lines.extend([f"{i:02x}0 <{name}>:", f" {i:x}0: {first}", f" {i:x}1: popq %rbp",
                      f" {i:x}2: retq"])
    return "\n".join(lines)


class ProbeAudit(unittest.TestCase):
    def test_small(self):
        self.assertEqual(set(audit.stack_usage(audit.disassemble(program())).values()), {16})

    def test_register_or_instruction(self):
        for inst in ("movq %xmm0, %rax", "vzeroupper", "flds (%rdi)", "ud2", "syscall"):
            with self.subTest(inst=inst), self.assertRaises(ValueError):
                audit.disassemble(program(inst))

    def test_kernel_integer_only(self):
        audit.check_integer_code(program("movq %rax, %rdi"), "bridge")
        for inst in ("xorps %xmm0, %xmm0", "movaps %xmm10, (%rax)", "vmovdqu %ymm1, (%rsi)",
                     "movq %mm2, %rax", "flds (%rdi)", "fstpt (%rax)", "vzeroupper", "emms"):
            with self.subTest(inst=inst), self.assertRaisesRegex(ValueError, "wifi.*SIMD"):
                audit.check_integer_code(program(inst), "wifi")
        with self.assertRaises(ValueError):
            audit.check_integer_code("file format mach-o", "empty")

    def test_stack(self):
        for inst in ("movq -0x8(%rsp), %rax", "movq -8(%rbp), %rax",
                     "movq %rax, %rsp", "subq %rax, %rsp", "subq $0x600, %rsp",
                     "jmp *%rax", "jmp 0x200", "callq 0x0", "callq *%rax"):
            with self.subTest(inst=inst), self.assertRaises(ValueError):
                audit.stack_usage(audit.disassemble(program(inst)))

    def test_budget(self):
        ops = {0: ("subq", "$0x200, %rsp"), 1: ("addq", "$0x200, %rsp"), 2: ("retq", "")}
        with self.assertRaisesRegex(ValueError, "budget"):
            audit.stack_usage({"test": ops})

    def test_missing_symbol(self):
        with self.assertRaises(ValueError):
            audit.disassemble(program().replace("_wa_start", "_not_the_entry"))

    def test_ir(self):
        ir = ("define i64 @wa_awdl_record() #0 {\n"
              "define i64 @wa_awdl_record_read() #0 {\n"
              "attributes #0 = { noredzone nounwind }")
        audit.check_ir(ir)
        for flag in ("noredzone", "nounwind"):
            with self.assertRaises(ValueError):
                audit.check_ir(ir.replace(flag, ""))
        with self.assertRaises(ValueError):
            audit.check_ir(ir + "\n invoke void @panic()")

    def test_mt7922_scan_helpers_are_local(self):
        names = ["wa_mt7922_caps", "wa_mt7922_observe", "wa_scan_step"]
        exports = ["_" + n for n in names] + ["_wa_mt7922_domain", "_wa_mt7922_listen"]
        ir = "".join(f"define void @{n}() #0 {{\n" for n in names)
        ir += "attributes #0 = { noredzone nounwind }\nattributes #1 = { noredzone nounwind }\n"
        mt7922.check_capability_abi(ir, exports)
        prefix = "_RNvMhash_16whateverair_coreNtB2_7Session"
        local = "".join(f"define internal fastcc void @{prefix}{callee}() #1 {{\n"
                        for callee in ("11finish_scan", "19serving_reservation"))
        mt7922.check_capability_abi(ir + local, exports)
        # Other targets do not explicitly allow local functions. Reject the same IR there.
        with self.assertRaises(ValueError):
            audit.check_ir(ir + local, set(names))
        for bad in (local.replace("internal ", ""), local.replace("fastcc ", ""),
                    local.replace("finish_scan", "unknown"), local + local,
                    local.replace(" #1", ""), local.replace(prefix, '"extra"')):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                mt7922.check_capability_abi(ir + bad, exports)
        for remaining in ("nounwind", "noredzone"):
            broken = ir.replace("#1 = { noredzone nounwind", "#1 = { " + remaining)
            with self.subTest(remaining=remaining), self.assertRaisesRegex(ValueError, "missing kernel compiler constraints"):
                mt7922.check_capability_abi(broken + local, exports)
        for bad in (exports[:-1], exports + ["_wa_unexpected"], exports + [exports[0]]):
            with self.subTest(exports=bad), self.assertRaisesRegex(ValueError, "export"):
                mt7922.check_capability_abi(ir + local, bad)

    def test_stack_alignment(self):
        ops = {0: ("callq", "0x10"), 1: ("retq", "")}
        with self.assertRaisesRegex(ValueError, "alignment"):
            audit.stack_usage({"caller": ops, "callee": {16: ("retq", "")}})

    def test_diagnostics(self):
        ok = "Dependencies: OK"
        self.assertEqual(probe.classify(ok), [])
        known = "Error: \nFilesystem error: Invalid ownership (501:20)\n" + ok
        self.assertEqual(len(probe.classify(known)), 1)
        for broken in [known + "\nError: unexpected", "Dependencies: missing",
                       "Error:\n" + ok, "Dependencies: OK?"]:
            with self.assertRaises(ValueError):
                probe.classify(broken)
