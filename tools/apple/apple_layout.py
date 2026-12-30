"""Compare object construction, vtables and local Mach-O relocations against the 25G332 KC."""
import re
import subprocess

from tools.apple import kernel_collection as kc
from tools.core.common import output, require, run

CALLS = {"blocked": 0xc50, "scan": 0x12c8, "cancel": 0x12a0,
         "stop": 0x5c8, "awdl": 0xfe8, "key": 0x1110}


# Byte offsets from the instance vptr exclude both __ZTV header words.
BORROWED = {
    "takeBuffer": (0x118, "__ZN17IO80211BufferPool9getBufferEv"),
    "giveBuffer": (0x118, "__ZN13IO80211Buffer12returnBufferEv"),
    "length": (0x138, "__ZN13IO80211Buffer9setLengthEm"),
    "capacity": (0x140, "__ZNK13IO80211Buffer11getCapacityEv"),
    "bytes": (0x158, "__ZN13IO80211Buffer14getBytesNoCopyEv"),
    "sendMail": (0x120, "__ZN17IO80211PostOffice8sendMailEP23IO80211SkywalkInterfacejPvmb"),
    "runGate": (0x120, "__ZN18IO80211CommandGate9runActionEP8OSObjectPFiS1_PvS2_S2_S2_ES2_S2_S2_S2_"),
    "sequence": (0x2f8, "__ZN22IO80211AWDLPeerManager18getCurrentAWSeqNumEv"),
    "pullTx": (0x298, "__ZN26IOSkywalkTxSubmissionQueue14requestDequeueEPvj"),
    "pushTx": (0x2a0, "__ZN26IOSkywalkTxCompletionQueue14enqueuePacketsEPKP15IOSkywalkPacketjj"),
    "pushRx": (0x2a0, "__ZN26IOSkywalkRxCompletionQueue14enqueuePacketsEPKP15IOSkywalkPacketjj"),
    "startCapture": (0x868, "__ZN6CCPipe9startPipeEv"),
}
CALLS.update({name: offset for name, (offset, _) in BORROWED.items()})


def declarations(text, name, count):
    marker = f"Vtable for '{name}' ({count + 3} entries)."
    require(text.count(marker) == 1, f"{name} vtable length or layout output format changed")
    block = text.split(marker)[1].split("\n\n")[0]
    rows = re.findall(r"^ *(\d+) \| (.+)$", block, re.MULTILINE)
    require([int(n) for n, _ in rows] == list(range(count + 3)) and
            rows[0][1] == "offset_to_top (0)" and rows[1][1] == name + " RTTI" and
            rows[-1][1] == "vcall_offset (0)", f"Invalid {name} table header or bounds")
    return [decl for _, decl in rows[2:-1]]


def compare_slot(slot, declaration, symbols, implementation):
    pure = "___cxa_pure_virtual" in symbols
    require(pure == ("[pure]" in declaration), f"{slot:#x} pure virtual slot mismatch")
    match = re.search(r"::([^(: ]+)\(", declaration)
    require(match, f"{slot:#x} unrecognized method name")
    method = match.group(1)
    if method.startswith("_abi_"):
        require(int(method[5:], 16) == slot, f"{slot:#x} invalid opaque placeholder")
    elif not method.startswith(("~", "_RESERVED")):
        # Check method names here. Separate full digests of symbols and compiled declarations cannot establish return types.
        token = f"{len(method)}{method}E"
        require(any(token in s for s in (implementation if pure else symbols)),
                f"{slot:#x} method name mismatch: {method}")


def check_calls(ir):
    for name, offset in CALLS.items():
        match = re.search(r"^define [^\n]+@" + name + r"\([^\n]*\{(.*?)^}", ir, re.M | re.S)
        require(match, f"Missing call to {name}")
        offsets = re.findall(r"getelementptr[^\n]+i64 (\d+)", match.group(1))
        require(offsets == [str(offset)], f"{name} compiled dispatch slot mismatch")


def object_sizes(data, components):
    # On x86_64, ecx carries the fourth integer argument to the OSMetaClass constructor.
    types = ("IO80211Controller IOEthernetInterface IOSkywalkInterface IOSkywalkNetworkInterface "
             "IOSkywalkEthernetInterface IO80211SkywalkInterface IO80211InfraInterface IO80211InfraProtocol "
             "IO80211VirtualInterface IO80211AWDLProtocol IOSkywalkPacketBufferPool IOSkywalkPacket "
             "IOSkywalkNetworkPacket IO80211NetworkPacket IO80211WorkQueue IO80211Buffer IO80211BufferPool "
             "IOSkywalkPacketQueue IOSkywalkTxSubmissionQueue IOSkywalkTxCompletionQueue "
             "IOSkywalkRxSubmissionQueue IOSkywalkRxCompletionQueue CCPipe CCStream CCLogStream "
             "CCDataStream CCFaultReporter CommonFaultReporter IO80211FaultReporter IO80211CommandGate "
             "IO80211PostOffice IO80211InterfaceMonitor IO80211QueueDescriptor IO80211Peer IO80211AWDLPeer "
             "IO80211PeerManager IO80211AWDLPeerManager IO80211P2PDataPathManager").split()
    targets = {f"__ZN{len(name)}{name}9MetaClassC1Ev": name for name in types}
    offsets, _ = kc.collection(data)
    sizes = {}
    for bundle in components:
        header = offsets[bundle]
        _, symbols, _ = kc.image(data, header)
        segments = [kc.read(data, pos+24, "4Q") for cmd, pos, _ in kc.commands(data, header, {2, 11})
                    if cmd == 0x19]
        for address, name in kc.definitions(data, symbols):
            if name not in targets:
                continue
            start = next(file + address - vm for vm, _, file, length in segments if vm <= address < vm + length)
            code = data[start:start+33]
            require(code[23] == 0xb9 and code[28] == 0xe8, f"Constructor arguments changed for {name}")
            sizes[targets[name]] = int.from_bytes(code[24:28], "little")
    require(set(sizes) == set(types), "Incomplete KC metaclass constructors")
    return sizes


def compare_object(obj, specs, tables):
    from tools.apple import tahoe
    # MH_OBJECT counts relocations per section. Locate the section via __const independently of function order.
    data = obj.read_bytes()
    sections = [pos+72+i*80 for cmd, pos, _ in kc.commands(data, 0, {1}) if cmd == 0x19
                for i in range(kc.read(data, pos+64, "I")[0])]
    base, = [kc.read(data, p+32, "Q")[0] for p in sections if data[p:p+7] == b"__const"
             and data[p+16:p+23] == b"__DATA\0"]
    names = {line.split()[-1]: int(line.split()[0], 16) for line in output("nm", "-nm", obj).splitlines()
             if "(__DATA,__const)" in line}
    rows = output("otool", "-rv", obj).split("Relocation information (__DATA,__const)")[1]
    reloc = {base+int(m[1], 16): m[2] for m in re.finditer(
        r"^([0-9a-f]+) +False +\?\( 3\) +True +UNSIGND +False +(\S+)$",
        rows.split("Relocation information")[0], re.M)}
    counts = {}
    for name, (parent, expected) in tahoe.classes_for(True, True).items():
        key = str(len(name)) + name
        first = names["__ZTV" + key] + 16
        native = tables[parent]
        derived = tables[specs[parent].get("implementation", parent)]
        require(names["__ZTVN" + key + "9MetaClassE"] - first == (len(native)+1)*8,
                f"Invalid vtable length for {name}")
        owned = 0
        for index, symbols in enumerate(native):
            slot = index*8
            target = reloc[first + slot]
            inherited = target in symbols
            tahoe.check_packet_slot(name, slot, inherited)
            if inherited:
                require(target != "___cxa_pure_virtual", f"{name} has unimplemented entries")
            else:
                tahoe.check_override(name, slot, target,
                                     derived[index] if "___cxa_pure_virtual" in symbols else symbols)
                owned += 1
        require(owned == expected, f"{name} defines {owned} methods, expected {expected}")
        counts[name] = len(native)
    return counts


def compile_headers(directory, specs, tables, sizes, extra=()):
    from tools.apple.apple import kernel_flags
    from tools.apple import tahoe
    headers = tahoe.prepare(directory, True, True)
    _, _, flags, cxx = kernel_flags(system_headers=False)
    command = ["xcrun", "clang++", *headers, *flags, *cxx, *(extra or ["-DWA_AWDL"])]
    run(*command, "-fsyntax-only", "tests/apple/layout.cpp")
    unit = directory / "objects.cpp"
    unit.write_text('#include "tests/apple/objects.cpp"\n' + "".join(
        f"static_assert(sizeof({name})=={size});\n" for name, size in sorted(sizes.items())))
    ir = directory / "objects.ll"
    layout = run(*command, "-S", "-emit-llvm", "-Xclang", "-fdump-vtable-layouts", unit, "-o", ir,
                 stdout=subprocess.PIPE, text=True).stdout
    check_calls(ir.read_text())
    for name, spec in specs.items():
        if "implementation" not in spec:
            continue
        native, derived = tables[name], tables[spec["implementation"]]
        for i, decl in enumerate(declarations(layout, name, len(native))):
            compare_slot(8*i, decl, native[i], derived[i])
    obj = directory / "native.o"
    run(*command, "-c", "wifi/frontends/apple/tahoe/native.cpp", "-o", obj)
    return compare_object(obj, specs, tables)
