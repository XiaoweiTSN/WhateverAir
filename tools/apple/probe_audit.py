"""Audit the six x86_64 probe functions and stop the build on unrecognized output."""
import re
import struct
from functools import lru_cache

from tools.core.common import output, require

FUNCTIONS = {"_wa_start", "_wa_stop", "_wa_probe_selftest", "_wa_probe_byte",
             "_wa_awdl_record", "_wa_awdl_record_read"}
# The probe verification budget is independent of the XNU stack limit.
STACK_BUDGET = 512


def check_integer_code(asm, label):
    # LLVM may still zero or copy small structures with XMM registers after autovectorization is disabled.
    require(re.search(r"(?m)^\s*[0-9a-fA-F]+:\s+\w", asm), f"No auditable disassembly for {label}")
    hazard = re.search(r"%(?:[xyz]?mm\d|st\b)|\b(?:vzero(?:upper|all)|emms|fxsave\w*|fxrstor\w*|"
                       r"fld[stl]?|fstp?[stl]?)\b", asm)
    if hazard:
        line = asm[asm.rfind("\n", 0, hazard.start())+1:].splitlines()[0]
        raise ValueError(f"{label} contains SIMD or floating-point instructions in kernel code: {line.strip()}")


def check_ir(ir, expected=frozenset(("wa_awdl_record", "wa_awdl_record_read")), *, internal=None):
    attrs = dict(re.findall(r"^attributes #(\d+) = \{ (.*) \}$", ir, re.M))
    # Inlining hints may leave local calls. Parse every definition and check its kernel attributes.
    entries = set()
    seen = set()
    for line in ir.splitlines():
        if not re.match(r"^\s*define\b", line):
            continue
        match = re.match(r"^define (.*?)@(\w+)\(.*?\).*? #(\d+)\b", line)
        require(match is not None, "Cannot verify kernel Rust function definitions")
        prefix, name, group = match.groups()
        require(name not in seen, f"Duplicate kernel Rust definition: {name}")
        seen.add(name)
        if prefix.startswith("internal "):
            require(internal is not None and prefix.startswith("internal fastcc ") and
                    re.fullmatch(internal, name), f"Unverified internal kernel Rust function: {name}")
        else:
            entries.add(name)
        flags = attrs.get(group, "").split()
        require("noredzone" in flags and "nounwind" in flags, f"{name} missing kernel compiler constraints")
    require(entries == expected, "Kernel Rust entry points changed")
    require(not re.search(r"\b(invoke|landingpad|resume)\b", ir), "Found Rust unwinding code")


def check_module(binary, manifest, symbols, *, iokit=False, native=False, station=False):
    """Verify the entry pointers, declarations and local relocations read by the loader."""
    data = binary.read_bytes()
    require(len(data) >= 32, "Short Mach-O header")
    magic, cpu, _, kind, count, size, _, _ = struct.unpack_from("<8I", data)
    require((magic, cpu, kind) == (0xfeedfacf, 0x01000007, 11), "Expected an x86_64 kernel extension")
    pos = 32
    table = None
    callbacks = {}
    if iokit:
        names = ["__GLOBAL__sub_I_station_service.cpp" if station else "__GLOBAL__sub_I_service.cpp"]
        if native:
            names.insert(0, "__GLOBAL__sub_I_native.cpp")
        # Each translation unit with a metaclass defines a local destructor with the same name. Keep all entries.
        terms = [int(x, 16) for x in re.findall(r"^([0-9a-f]+) t __GLOBAL__D_a$",
                                                output("nm", "-n", binary), re.M)]
        require(len(terms) == len(names) == len(set(terms)), "Missing or duplicate metaclass destructor entry")
        callbacks = {b"__mod_init_func": [symbols.get(k) for k in names], b"__mod_term_func": terms}
    registered = {}
    require(pos + size <= len(data), "Truncated load commands")
    for _ in range(count):
        require(pos + 8 <= 32 + size, "Truncated load command header")
        cmd, length = struct.unpack_from("<II", data, pos)
        require(8 <= length <= 32 + size - pos, "Invalid load command size")
        if cmd == 0x19:  # LC_SEGMENT_64
            require(length >= 72, "Truncated segment information")
            sections, = struct.unpack_from("<I", data, pos + 64)
            require(length == 72 + 80 * sections, "Invalid segment information size")
            for i in range(sections):
                fields = struct.unpack_from("<16s16sQQI", data, pos + 72 + i * 80)
                name, segment = (v.rstrip(b"\0") for v in fields[:2])
                addr, n, off = fields[2:]
                if iokit and (segment, name) in {
                        (b"__TEXT", b"__cstring"), (b"__DATA", b"__mod_init_func"),
                        (b"__DATA", b"__mod_term_func"), (b"__DATA", b"__got"),
                        (b"__DATA", b"__common")}:
                    require(name == b"__common" or off + n <= len(data), "Truncated IOKit segment")
                    if name in callbacks:
                        targets = callbacks[name]
                        require(name not in registered and n == len(targets) * 8 and
                                list(struct.unpack_from(f"<{len(targets)}Q", data, off)) == targets,
                                "Invalid service class registration or removal entry point")
                        registered[name] = set(range(addr, addr + n, 8))
                    continue
                require((segment, name) in {(b"__TEXT", b"__text"), (b"__TEXT", b"__const"),
                                            (b"__TEXT", b"__eh_frame"), (b"__DATA", b"__const"),
                                            (b"__DATA", b"__data")}, f"Unexpected section {segment}/{name}")
                require(off + n <= len(data), "Truncated data segment")
                if name == b"__data":
                    start = symbols["_kmod_info"] - addr
                    require(0 <= start <= n - 196, "kmod_info out of bounds")
                    table = data[off+start:off+start+196]
        pos += length
    require(pos == 32 + size and table is not None, "Missing kmod_info")
    require(struct.unpack_from("<QII", table) == (0, 1, 0xffffffff), "Invalid kmod_info header")
    require(table[16:80].split(b"\0")[0] == manifest["CFBundleIdentifier"].encode() and
            table[80:144].split(b"\0")[0] == manifest["CFBundleVersion"].encode(),
            "kmod_info differs from Info.plist")
    entries = ("__start", "__stop") if iokit else ("_wa_start", "_wa_stop")
    require(all(name in symbols for name in entries) and
            struct.unpack_from("<QQ", table, 180) == tuple(symbols[e] for e in entries),
            "Invalid kernel module entry point")
    relocs = output("otool", "-rv", binary)
    fixed = {int(i, 16) for i in re.findall(r"^([\da-f]+)\s+False\s+.*UNSIGND.*__TEXT,__text",
                                           relocs, re.M)}
    require({symbols["_kmod_info"] + i for i in (180, 188)} <= fixed, "Missing entry pointer relocation")
    if iokit:
        require(registered.keys() == callbacks.keys() and set.union(*registered.values()) <= fixed,
                "Missing service class registration, removal or relocation")


def disassemble(text):
    functions = {}
    body = None
    for line in text.splitlines():
        label = re.match(r"^([0-9a-f]+) <([^>]+)>:$", line)
        if label:
            name = label[2]
            require(name not in functions, "Duplicate function label")
            body = functions[name] = {}
        elif body is not None and line.strip():
            match = re.match(r"^\s*([0-9a-f]+):\s+(\w+)\s*(.*)$", line)
            require(match is not None, f"Unrecognized disassembly: {line}")
            addr, op, args = match.groups()
            args = args.split("##")[0].strip()
            require(re.fullmatch(r"(?:mov(?:abs|z[bw]|s[bwl])?|lea|add|sub|inc|dec|and|or|"
                                 r"xor|shl|shr|test|cmp|nop)[bwlq]?|set[a-z]+|cmov[a-z]+|"
                                 r"j[a-z]+|callq|retq|pushq|popq", op) and
                    not re.search(r"%(?:[xyz]?mm|st|k\d|[cdefgs]s\b)", args),
                    f"Unexpected kernel instruction: {op} {args}")
            body[int(addr, 16)] = (op, args)
    require(set(functions) == FUNCTIONS and all(functions.values()), "Unexpected set of disassembled functions")
    return functions


def stack_usage(functions):
    """Compute stack depth along every reachable branch. The fixed callback edge applies only to the built-in wa_probe_byte."""
    by_addr = {min(body): name for name, body in functions.items()}
    callers = set()

    @lru_cache(None)
    def depth(name):
        require(name not in callers, "Recursive probe call")
        callers.add(name)
        body = functions[name]
        addresses = sorted(body)
        following = dict(zip(addresses, addresses[1:]))
        pending = [(addresses[0], 0, None)]
        visited = {}
        peak, exits = 0, 0
        while pending:
            pc, used, frame = pending.pop()
            require(pc in body, f"{name} branches out of bounds")
            if pc in visited:
                require(visited[pc] == (used, frame), f"{name} has inconsistent stack depths")
                continue
            visited[pc] = used, frame
            op, args = body[pc]
            if not op.startswith("nop"):
                for offset, reg in re.findall(r"(-?(?:0x[\da-f]+|\d+)?)\(%(rsp|rbp)\)", args):
                    base = used if reg == "rsp" else frame
                    require(base is not None and used + int(offset or 0, 0) >= base,
                            f"{name} accesses the red zone")
                require(not re.search(r"\(%r[bs]p,", args), "Dynamic index in stack access")
            if op == "pushq":
                used += 8
            elif op == "popq":
                require(args != "%rsp", "Cannot track stack pointer")
                used -= 8
                if args == "%rbp":
                    frame = None
            elif (op, args) == ("movq", "%rsp, %rbp"):
                frame = used
            elif op in ("subq", "addq") and args.endswith(", %rsp"):
                require(args.startswith("$"), "Variable-size stack frame")
                used += int(args[1:].split(",")[0], 0) * (1 if op == "subq" else -1)
            elif op == "callq":
                require(used % 16 == 8, f"{name} violates 16-byte stack alignment before call")
                if args.startswith("*"):
                    require(name == "_wa_awdl_record_read", "Unexpected indirect call")
                    target = "_wa_probe_byte"
                else:
                    target = by_addr.get(int(args.split()[0], 0))
                require(target is not None, "Call to unknown function")
                peak = max(peak, used + 8 + depth(target))
            elif op == "retq":
                require(used == 0 and frame is None, "Stack frame not restored on return")
                exits += 1
                continue
            elif op.startswith("j"):
                require(args.startswith("0x"), "Indirect jump")
                pending.append((int(args.split()[0], 0), used, frame))
                if op == "jmp":
                    continue
            elif re.search(r"%(?:[re]?[sb]p|[sb]pl)$", args):
                raise ValueError(f"Unrecognized stack operation: {op} {args}")
            require(used >= 0, "Stack underflow")
            peak = max(peak, used)
            pending.append((following.get(pc), used, frame))
        require(exits > 0, "Function has no exit")
        callers.remove(name)
        return peak

    result = {k: depth(k) + 8 for k in functions}  # Includes the return address pushed by the caller.
    require(max(result.values()) <= STACK_BUDGET, "Probe exceeds stack budget")
    return result


def audit(binary, manifest, directory):
    check_ir((directory / "awdl.ll").read_text())
    for target in [directory / "awdl.o", binary]:
        require(not output("nm", "-u", target), f"{target.name} has unresolved dependencies")
    nm = output("nm", "-n", binary)
    symbols = {name: int(value, 16) for value, name in
               re.findall(r"^([0-9a-f]+) [tTdD] (\S+)$", nm, re.M)}
    require(set(symbols) == FUNCTIONS | {"_kmod_info"}, "Entry point, global or code dependencies changed")
    check_module(binary, manifest, symbols)
    assembly = output("objdump", "-d", "--no-show-raw-insn", binary)
    (directory / "disassembly.txt").write_text(assembly + "\n")
    functions = disassemble(assembly)
    require(all(min(body) == symbols[name] for name, body in functions.items()), "Symbol boundary alignment mismatch")
    return stack_usage(functions)
