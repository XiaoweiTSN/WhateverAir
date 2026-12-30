"""Read static C++ vtables only for known components in the Tahoe x86_64 boot collection."""
import struct
import uuid
from collections import defaultdict

from tools.core.common import require


def read(data, offset, fmt):
    size = struct.calcsize("<" + fmt)
    require(0 <= offset <= len(data) - size, "Mach-O field out of bounds")
    return struct.unpack_from("<" + fmt, data, offset)


def string(data, offset, end):
    require(0 <= offset < end <= len(data), "Mach-O string offset out of bounds")
    stop = data.find(b"\0", offset, end)
    require(stop != -1, "Unterminated Mach-O string")
    return data[offset:stop].decode("ascii")


def commands(data, header, allowed):
    magic, cpu, _, kind, count, length = read(data, header, "6I")
    require(magic == 0xfeedfacf and cpu == 0x01000007 and kind in allowed,
            "Expected an x86_64 Mach-O fileset and its kernel components")
    pos = header + 32
    end = pos + length
    require(end <= len(data) and count <= length // 8, "Truncated Mach-O load command table")
    for _ in range(count):
        cmd, size = read(data, pos, "II")
        require(size >= 8 and not size % 8 and pos + size <= end, "Invalid Mach-O load command size")
        yield cmd, pos, size
        pos += size
    require(pos == end, "Mach-O command count mismatch")


def collection(data):
    components, bases = {}, []
    for cmd, p, size in commands(data, 0, {0xc}):  # MH_FILESET
        if cmd == 0x80000035:  # LC_FILESET_ENTRY
            require(size >= 32, "Truncated fileset directory")
            offset, name = read(data, p + 16, "QI")
            require(name >= 32, "Invalid fileset name offset")
            key = string(data, p + name, p + size)
            require(key not in components and offset < len(data), "Duplicate or out-of-bounds fileset entry")
            components[key] = offset
        if cmd == 0x19:  # LC_SEGMENT_64
            require(size >= 72, "Truncated fileset segment")
            address, length = read(data, p + 24, "QQ")
            if length:
                bases.append(address)
    require(bases and components, "Missing fileset layout")
    return components, min(bases)


def image(data, offset):
    identity = symbols = segment = None
    for cmd, p, size in commands(data, offset, {2, 0xb}):  # MH_EXECUTE / MH_KEXT_BUNDLE
        if cmd == 0x1b:
            require(size == 24 and not identity, "Invalid component UUID")
            identity = str(uuid.UUID(bytes=data[p+8:p+24])).upper()
        if cmd == 2:
            require(size == 24 and not symbols, "Invalid component symbol table")
            symbols = read(data, p + 8, "4I")
        if cmd == 0x19:
            require(size >= 72, "Truncated component segment")
            if data[p+8:p+24].rstrip(b"\0") == b"__DATA":
                addr, _, pos, length = read(data, p + 24, "4Q")
                require(pos + length <= len(data) and not segment, "Invalid data segment")
                segment = addr, pos, length
    require(identity and symbols, "Component lacks UUID or symbol table")
    return identity, symbols, segment


def definitions(data, symtab):
    start, count, strings, length = symtab
    require(start + count * 16 <= len(data) and strings + length <= len(data),
            "Component symbol table out of bounds")
    for i in range(count):
        idx, kind, _, _, value = read(data, start + i * 16, "IBBHQ")
        if value and idx and kind & 0xee == 0xe:  # Non-debug N_SECT entry
            yield value, string(data, strings + idx, strings + length)


def vtable(data, base, segment, names, symbol):
    # Primary vtables start with offset-to-top and RTTI. Check the next symbol at the end.
    require(segment, "Missing component data segment")
    start, pos, length = segment
    matches = [addr for addr, aliases in names.items() if symbol in aliases]
    require(len(matches) == 1, f"Expected a unique location for {symbol}")
    address = matches[0]
    end = min((x for x in names if x > address), default=0)
    require(start <= address < end <= start + length and
            24 <= end - address <= 16 * 1024 and not (end - address) % 8,
            f"Unexpected length for {symbol}")
    raw = read(data, pos + address - start, f"{(end - address) // 8}Q")
    require(raw[:2] == (0, 0), f"Unexpected header for {symbol}")
    entries = []
    for index, packed in enumerate(raw[2:]):
        if not packed and index == len(raw) - 3:
            break  # Some tables end with one zero padding word for alignment.
        # dyld_chained_ptr_64_kernel_cache_rebase. Accept only unauthenticated pointers within this collection.
        require(packed and not packed & 0x8007ffffc0000000, f"Unsupported pointer format for {symbol}")
        target = base + (packed & 0x3fffffff)
        require(target in names, f"Cannot resolve {symbol} entry {index}")
        entries.append(sorted(names[target]))
    require(entries, f"Empty table for {symbol}")
    return entries


def inspect(data, expected, tables):
    components, base = collection(data)
    names = defaultdict(list)
    segments = {}
    for name, identity in expected.items():
        require(name in components, f"Missing component {name}")
        actual, symbols, segments[name] = image(data, components[name])
        require(identity == actual, f"{name} UUID differs from baseline")
        for addr, symbol in definitions(data, symbols):
            names[addr].append(symbol)
    result = {}
    for name, spec in tables.items():
        symbol = f"__ZTV{len(name)}{name}"
        result[name] = vtable(data, base, segments[spec["component"]], names, symbol)
    return result


def virtual_targets(data, calls):
    """Locate direct branch targets in primary boot collection vtables. Include aliases sharing an address."""
    components, base = collection(data)
    targets = defaultdict(set)
    tables = set()
    for header in components.values():
        _, symbols, _ = image(data, header)
        for address, symbol in definitions(data, symbols):
            if symbol.startswith("__ZTV"):
                tables.add(address)
            if symbol in calls:
                targets[address].add(symbol)
    hits = set()
    for cmd, p, _ in commands(data, 0, {0xc}):
        if cmd != 0x19:
            continue
        vm, _, pos, size = read(data, p+24, "4Q")
        for a in tables:
            if not vm <= a < vm + size:
                continue
            # Skip offset-to-top and RTTI. Decode only contiguous rebase pointers in this KC.
            for slot in range(pos + a - vm + 16, pos + size - 7, 8):
                packed, = read(data, slot, "Q")
                if not packed or packed & 0x8007ffffc0000000:
                    break
                hits.update(targets.get(base + (packed & 0x3fffffff), ()))
    return hits
