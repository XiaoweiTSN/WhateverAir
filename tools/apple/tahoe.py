"""Generate dispatch entries from the local Tahoe ABI and compare each slot with the host KC."""
import re
from pathlib import Path

from tools.apple import apple, kernel_collection as kc
from tools.core import upstream
from tools.analysis import region
from tools.core.common import ROOT, output, require

SDK = ROOT / "sdk"


IMPLEMENTED = {"getOP_MODE", "getHW_ADDR", "getSUPPORTED_CHANNELS", "getHW_SUPPORTED_CHANNELS",
               "getCHANNELS_INFO", "getWCL_CHANNELS_INFO", "setWCL_SCAN_REQ", "setWCL_SCAN_ABORT"}


def check_coexistence(names):
    # 25G332 IO80211Family apple80211* dispatch reads these Infra vtable offsets directly.
    # The last 199 of 668 slots handle requests. Counters depend on declaration order as well as signatures.
    for slot, name in ((0xf98, "getMAX_NSS_FOR_AP"), (0x11e0, "setBTCOEX_PROFILE"),
                       (0x11e8, "setBTCOEX_PROFILE_ACTIVE"), (0x11f8, "setBTCOEX_2G_CHAIN_DISABLE"),
                       (0x14b0, "setBTCOEX_EXT_PROFILE"), (0x10a0, "getWCL_LOW_LATENCY_INFO_STATS"),
                       (0x10a8, "getWCL_BGSCAN_CACHE_RESULT"), (0x1288, "setWCL_LEGACY_ROAM_PROFILE_CONFIG"),
                       (0x1290, "setWCL_ROAM_PROFILE_CONFIG"), (0x1308, "setWCL_ULOFDMA_STATE"),
                       (0x1320, "setOS_FEATURE_FLAGS"), (0x1340, "setWCL_CONFIG_BG_MOTIONPROFILE"),
                       (0x1348, "setWCL_CONFIG_BG_NETWORK"), (0x1350, "setWCL_CONFIG_BGSCAN"),
                       (0x1358, "setWCL_CONFIG_BG_PARAMS")):
        index = slot // 8 - (668 - 199)
        require(len(names) == 199 and names[index] == name,
                f"Request counter differs from 25G332 dispatch for {name} +{slot:#x}")


def unsupported(header, implemented=frozenset()):
    # C++ override checks implemented signatures. Explicitly reject remaining pure virtual methods.
    decls = re.findall(r"^\s*virtual IOReturn (\w+)\(((?:unsigned int|\w+)\*)\) = 0;\s*$",
                       header, re.M)
    require(len(decls) == len(set(decls)) == 199,
            "Infra request declaration count or format changed")
    require(implemented <= {name for name, _ in decls}, "Implemented request absent from target declarations")
    if "setWCL_ASSOCIATE" in implemented:
        check_coexistence([name for name, _ in decls])
    lines = []
    for index, (name, arg) in enumerate(decls):
        if name in implemented:
            continue
        observe = f"observeUnsupported({index}); " if implemented else ""
        if "setWCL_ASSOCIATE" in implemented and name in ("setBTCOEX_PROFILE", "setBTCOEX_2G_CHAIN_DISABLE"):
            message = 255 if name == "setBTCOEX_PROFILE" else 260
            arg += "data"
            observe += f"observeRadioRequest({message},data); "
        lines.append(f"IOReturn {name}({arg}) override {{ {observe}return kIOReturnUnsupported; }}\n")
    return "".join(lines)


STATION = {"getCOUNTRY_CHANNELS", "setWCL_ASSOCIATE", "setWCL_JOIN_ABORT", "setWCL_LEAVE_NETWORK", "setWCL_LINK_UP_DONE",
           "getHT_CAPABILITY", "getVHT_CAPABILITY", "getHE_CAPABILITY",
           "getRATE", "getGUARD_INTERVAL", "getMCS", "getMCS_VHT",
           "setWCL_SET_SCAN_HOME_AWAY_TIME", "setWCL_ARP_MODE", "setWCL_LIMITED_AGGREGATION",
           "setWCL_SET_ROAM_LOCK", "setWCL_REASSOC", "setWCL_ROAM_PROFILE_CONFIG",
           "getPOWERSAVE", "setPOWERSAVE", "setPM_MODE", "setWCL_REAL_TIME_MODE", "setWCL_QOS_PARAMS",
           "setWCL_UPDATE_FAST_LANE", "setINFRA_ENUMERATED",
           "setPRIVATE_MAC", "setIE", "getWCL_FW_HOT_CHANNELS", "setBSS_BLACKLIST",
           "getCHANNEL", "getRSSI", "getNSS", "getBEACON_INFO", "getWCL_BSS_INFO",
           "getWCL_EXTENDED_BSS_INFO", "getWCL_TRAFFIC_COUNTERS", "getWCL_LOW_LATENCY_INFO"}


# 25G332 numbers each direction independently in slots 505–567.
PROXIMITY = (1, 4, 9, 13, 116, 117, 118, 122, 126, 129, 130, 132, 134, 135, 136, 155, 158,
             205, 208, 213, 220, 226, 247, 262, 338, 341, 344,
             1, 4, 116, 117, 118, 122, 125, 126, 129, 132, 134, 135, 136, 143, 149, 151, 155,
             164, 205, 208, 213, 219, 220, 225, 226, 229, 262, 263, 293, 342, 344, 411, 414, 418, 432, 467)


def proximity(header):
    decls = re.findall(r"^\s*virtual IOReturn (\w+)\((\w+\*)\) = 0;\s*$", header, re.M)
    require(len(decls) == len(set(decls)) == len(PROXIMITY) == 63,
            "Role 6 request table changed")
    lines = []
    for index, ((name, arg), request) in enumerate(zip(decls, PROXIMITY)):
        setter = index >= 27
        require(name.startswith("set" if setter else "get"), "AWDL request direction mismatch")
        lines.append(f"IOReturn {name}({arg}p) override "
                     f"{{ return dispatch({str(setter).lower()},{request},p,{index}); }}\n")
    return "".join(lines)


def prepare(work, station=False, awdl=False):
    root = Path(work) / "tahoe"
    root.mkdir(exist_ok=True)
    region.database(root)
    implemented = IMPLEMENTED | STATION if station else IMPLEMENTED
    if awdl:
        require(station, "The virtual interface depends on the infrastructure controller.")
        implemented = implemented | {"setVIRTUAL_IF_CREATE"}
        (root / "proximity.inc").write_text(proximity((SDK / "tahoe/io80211_awdl.h").read_text()))
    infra = (SDK / "tahoe/io80211_infra.h").read_text()
    (root / "unsupported.inc").write_text(unsupported(infra, implemented))
    return ["-D__PRIVATE_SPI__", "-I", SDK, "-isystem", upstream.headers("MacKernelSDK"), "-I", root]


# Pin the IONetworkingFamily system table, pairing and TX entry points.
BSD = {"component": "com.apple.iokit.IONetworkingFamily", "slots": 340,
       "sha256": "e3186077dde09110a8e70db70a6fb69d1c003ddfa8d65190144f93f63f574de5",
       "anchors": {"0x680": "__ZNK9IOService11getProviderEv",
                   "0x9a0": "__ZN19IOEthernetInterface21attachToDataLinkLayerEjPv",
                   "0x9a8": "__ZN18IONetworkInterface23detachFromDataLinkLayerEjPv",
                   "0x9c8": "__ZN18IONetworkInterface24configureOutputPullModelEjjjjj",
                   "0x9e0": "__ZN18IONetworkInterface20dequeueOutputPacketsEjPP6__mbufS2_PjPy"}}
CLASSES = {"WhateverAirController": ("IO80211Controller", 30),
           "WhateverAirInfra": ("IO80211InfraProtocol", 210),
           "WhateverAirBSD": ("IOEthernetInterface", 6)}

# Ordinary 25G332 packets lack +1f0. Derive a wireless packet and check every inherited slot before registering the virtual interface.
PACKET_TABLES = {
    "IOSkywalkPacketBufferPool": {
        "component": "com.apple.iokit.IOSkywalkFamily", "slots": 51,
        "sha256": "40633ea6ba2575a933c591d79a1d1d7f9cfcce59a0618da196eafe916516c9bc",
        "anchors": {"0x180": "__ZN25IOSkywalkPacketBufferPool9newPacketEP25IOSkywalkPacketDescriptorPP15IOSkywalkPacket"}},
    "IOSkywalkNetworkPacket": {
        "component": "com.apple.iokit.IOSkywalkFamily", "slots": 61,
        "sha256": "3e5269c47bf04696996c614e6da5657f402b53c07ce22053ea4fe92603af69ce",
        "anchors": {"0x1e0": "__ZN15IOSkywalkPacket13disposePacketEv"}},
    "IO80211NetworkPacket": {
        "component": "com.apple.iokit.IO80211Family", "slots": 72,
        "sha256": "c3925a2e698c3a978c256a77392505f2f9382da07841481e948af27b329089c8",
        "anchors": {"0x118": "__ZN15IOSkywalkPacket12initWithPoolEP25IOSkywalkPacketBufferPoolP25IOSkywalkPacketDescriptorj",
                    "0x178": "__ZNK15IOSkywalkPacket21getDataVirtualAddressEv",
                    "0x1f0": "__ZN20IO80211NetworkPacket17getVirtualAddressEv",
                    "0x1f8": "__ZN20IO80211NetworkPacket13getBufferSizeEv"}}}


def check_packet_slot(name, slot, external):
    required = {"WhateverAirAWDL": (0xf30, 0xf38), "WhateverAirPacketPool": (0x180,),
                "WhateverAirPacket": (0x1f0, 0x1f8)}
    if slot in required.get(name, ()):
        require(not external, f"{name} direct packet callback +{slot:#x} lacks an override")


def method(symbol):
    # Itanium ABI uses a class substitution for the argument of IOService::attach(IOService *).
    if symbol == "__ZN9IOService6attachEPS_":
        return ("", "6attachEP9IOService")
    match = re.match(r"^__ZN(K?)([1-9][0-9]*)", symbol)
    require(match is not None, f"Unrecognized member function: {symbol}")
    return match[1], symbol[match.end() + int(match[2]):]


def check_override(name, slot, local, expected):
    require(re.match(r"^__ZNK?" + str(len(name)) + name, local) and
            any(method(local) == method(native) for native in expected),
            f"{name} +{slot:#x} override position or parameter mismatch: {local}")


# The station target overrides 25G332 media selection, output mode, dequeue callbacks and multicast handling.
STATION_METHODS = {
    0x8f0: "__ZN19IONetworkController12selectMediumEPK15IONetworkMedium",
    0x9d8: "__ZN19IONetworkController18configureInterfaceEP18IONetworkInterface",
    0xa28: "__ZN19IONetworkController11outputStartEP18IONetworkInterfacej",
    0xb30: "__ZN17IO80211Controller16setMulticastModeEb",
    0xb38: "__ZN20IOEthernetController16setMulticastListEP17IOEthernetAddressj",
    0xe70: "__ZN17IO80211Controller16setMulticastListEPK10ether_addrj",
}


def classes_for(station, awdl):
    classes = dict(CLASSES)
    if awdl:
        require(station, "Virtual table lacks primary interface")
        classes["WhateverAirAWDL"] = ("IO80211AWDLProtocol", 73)
        classes["WhateverAirPacketPool"] = ("IOSkywalkPacketBufferPool", 4)
        classes["WhateverAirPacket"] = ("IO80211NetworkPacket", 5)
    if station:
        base, count = classes["WhateverAirController"]
        classes["WhateverAirController"] = (base, count + len(STATION_METHODS) + int(awdl))
    return classes


def audit(binary, profile, collection, *, station=False, awdl=False):
    specs = {**profile["tables"], "IOEthernetInterface": BSD}
    if awdl:
        specs.update(PACKET_TABLES)
    tables = kc.inspect(collection, profile["uuids"], specs)
    for name, entries in tables.items():
        apple.verify_table(name, specs[name], entries)
    data = binary.read_bytes()
    _, symbols, (vm, pos, size) = kc.image(data, 0)
    names, text = {}, {}
    for address, symbol in kc.definitions(data, symbols):
        if symbol.startswith(("__ZN", "__ZTV")) and "WhateverAir" in symbol:
            names[symbol] = address
            require(address not in text, "Ambiguous local method address")
            text[address] = symbol
    relocations = {}
    for match in re.finditer(r"^([\da-f]+) +False +\?\( 3\) +(True|False) +UNSIGND +False +(.+)$",
                             output("otool", "-rv", binary), re.M):
        address = int(match[1], 16)
        require(address not in relocations, "Duplicate 64-bit absolute relocation")
        relocations[address] = match[2] == "True", match[3].strip()

    counts = {}
    classes = classes_for(station, awdl)
    for name, (base, overrides) in classes.items():
        native = tables[base]
        concrete = tables[specs[base].get("implementation", base)]
        token = str(len(name)) + name
        start = names["__ZTV" + token]
        end = names["__ZTVN" + token + "9MetaClassE"]
        require(vm <= start < end <= vm + size and end - start == (len(native) + 3) * 8,
                f"Unexpected final vtable bounds for {name}")
        entries = kc.read(data, pos + start - vm, f"{len(native) + 3}Q")
        require(entries[:2] == (0, 0) and entries[-1] == 0 and
                not any(p in relocations for p in (start, start + 8, end - 8)), "Vtable boundary mismatch")
        owned = 0
        for i, (available, value) in enumerate(zip(native, entries[2:-1])):
            slot = i * 8
            address = start + 16 + slot
            require(address in relocations, f"{name} +{slot:#x} lacks pointer relocation")
            external, target = relocations[address]
            check_packet_slot(name, slot, external)
            if base == "IO80211Controller" and slot in STATION_METHODS:
                require(STATION_METHODS[slot] in available and external != station,
                        f"Station interface +{slot:#x} signature or override ownership changed")
            if external:
                require(not value and target in available and target != "___cxa_pure_virtual",
                        f"{name} +{slot:#x} inherited method mismatch: {target}")
            else:
                require(target.endswith("(__TEXT,__text)") and value in text,
                        f"{name} +{slot:#x} local relocation does not point to a method")
                expected = concrete[i] if "___cxa_pure_virtual" in available else available
                check_override(name, slot, text[value], expected)
                owned += 1
        require(owned == overrides, f"{name} override count changed: {owned} / {overrides}")
        counts[name] = dict(slots=len(native), overrides=owned)
    return counts
