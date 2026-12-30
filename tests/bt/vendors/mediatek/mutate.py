"""Mutate copies under build only. Compiler errors, timeouts and unexpected crashes do not count as detections."""
from pathlib import Path
import platform
import resource
import signal
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[4]))
from tools.vendors.mediatek.bt import host, usb_test, patch_core_test, patch_bridge_test

# Module A mutations must trigger runtime assertions (SIGABRT).
loader_cases = [
    ("Image marker", "le32(bytes+24)!=0xffffffff", "false"),
    ("Section end", "span>size-start", "false"),
    ("Download length", "dl>span", "false"),
    ("Select firmware by product ID alone", "r.chip==0x7922", "true"),
    ("Ignore revision", "(r.revision&255)==0", "true"),
    ("Download resident image", "++r.skipped; return true", "++r.skipped; break"),
    ("Ignore busy", "if (status==Send) break", "if (status!=Error) break"),
    ("Reorder chunks", "first ? 1", "first ? 2"),
    ("Skip warm boot liveness check", "return verify(usb,r)", "return r.skipped || verify(usb,r)"),
    ("Skip reset", "usb.live() && reset()", "usb.live() && false"),
    ("Skip readiness wait after reset", "if (v&0x100)", "if (true)"),
    ("Misreport retry failure", "reset() && start()", "reset() && (start() || true)"),
    ("Missing Reset", "r.lastCommand=check.opcode;", "r.lastCommand=check.opcode; if(check.opcode==0x0c03) continue;"),
    ("Missing Version", "r.lastCommand=check.opcode;", "r.lastCommand=check.opcode; if(check.opcode==0x1001) continue;"),
    ("Missing address", "r.lastCommand=check.opcode;", "r.lastCommand=check.opcode; if(check.opcode==0x1009) continue;"),
    ("Invalid address", "!any || all==255", "all==255 && !any"),
    ("Wrong response ID", "event[3]!=cmd[0]", "false"),
    ("Ignore timeout cancellation", "usb.cancel();", ""),
    ("Missing handoff", "usb.close();", ""),
    ("Issue command after unplug", "!usb.live() || !usb.command(cmd", "!usb.command(cmd"),
    ("Leave interrupt request pending", "pipe->abort(IOUSBHostIOSource::kAbortSynchronous);", ""),
    ("Cancel asynchronously", "pipe->abort(IOUSBHostIOSource::kAbortSynchronous);", "pipe->abort(0);"),
    ("Ignore endpoint direction", "return in && out ? events : 0;", "return in || out ? events : 0;"),
    ("Leave interface open", "interface->close(client);", ""),
    ("Leave device open", "device->close(client);", ""),
    ("Ignore disable switch", "if (off)", "if (false && off)"),
]

# Module B cases (name, file, original, replacement, test, allow SIGSEGV on PROT_READ)
patch_cases = [
    ("B-Skip early SRS branch", "patch/mt7922_tahoe.hpp",
     "0xe9, 0xf6, 0x04, 0x00, 0x00, 0x85", "0xe9, 0xf7, 0x04, 0x00, 0x00, 0x85", "core", False),
    ("B-Leave initial transport nonzero", "patch/mt7922_tahoe.hpp",
     "0x31, 0xc0, 0x89, 0x05, 0x4d", "0x31, 0xc9, 0x89, 0x05, 0x4d", "core", False),
    ("B-Write initial transport at wrong offset", "patch/mt7922_tahoe.hpp",
     "0x89, 0x05, 0x4d, 0xe9, 0x9c", "0x89, 0x05, 0x4c, 0xe9, 0x9c", "core", False),
    ("B-Ignore same-page target", "patch/rules.hpp",
     "if (rule.witnessLength) {", "if (false && rule.witnessLength) {", "core", False),
    ("B-Ignore rule mask", "patch/rules.hpp",
     "const uint8_t mask = rule.findMask ? rule.findMask[i] : 0xffu;",
     "const uint8_t mask = 0xffu;", "core", False),
    ("B-Stop at first page match", "patch/rules.hpp",
     "if (r.bit < 32) applied |= (1u << r.bit);",
     "if (r.bit < 32) { applied |= (1u << r.bit); return applied; }", "core", False),
    ("B-Ignore target binary", "patch/rules.hpp",
     "if (rule.target != target || !rule.find || !rule.replace || rule.length == 0)",
     "(void)target; if (!rule.find || !rule.replace || rule.length == 0)", "core", False),
    ("B-Remap native device", "patch/mt7922_tahoe.hpp",
     "return isNonBamMt7922(vid, pid);", "return isKnownMtkUsbId(vid, pid);", "core", False),
    ("B-Omit RZ616", "patch/mt7922_tahoe.hpp",
     "{0x0e8d, 0x223c}", "{0x0e8d, 0xffff}", "core", False),
    ("B-Dirty clean APFS page", "patch/page_store.hpp",
     "if (!matchesAny(page, kPageSize, rules, ruleCount, target))\n            return 0;",
     "page[0] = page[0]; if (!matchesAny(page, kPageSize, rules, ruleCount, target)) return 0;",
     "core", True),
    ("B-Skip restoring original bytes before revalidation", "patch/page_store.hpp",
     "if (rec && memcmp(page, rec->original, kPageSize) != 0)\n            memcpy(page, rec->original, kPageSize);",
     "(void)page;", "core", False),
    ("B-Skip restoring modified bytes after revalidation", "patch/page_store.hpp",
     "if (memcmp(page, existing->patched, kPageSize) != 0)\n                memcpy(page, existing->patched, kPageSize);",
     "(void)page;", "core", False),
    ("B-Apply changes after validation failure", "patch/page_store.hpp",
     "if (!valid) return 0;",
     "if (false && !valid) return 0;", "core", True),
    ("B-Overwrite old page on overflow", "patch/page_store.hpp",
     "if (slotIdx >= kCapacity) {\n            ++stats_.overflows;\n            return 0;\n        }",
     "if (slotIdx >= kCapacity) { slotIdx = 0; }", "core", True),
    ("B-Fail to reclaim stale vid for same vnode", "patch/page_store.hpp",
     "records_[i].key.vnode == key.vnode &&\n                    records_[i].key.vid != key.vid &&\n                    records_[i].key.offset == key.offset",
     "false", "core", False),
    ("B-Ignore vnode vid reuse", "patch/page_store.hpp",
     "return vnode == o.vnode && vid == o.vid && offset == o.offset;",
     "return vnode == o.vnode && offset == o.offset;", "core", False),
    ("B-Share HCI state across devices", "patch/hci_filter.hpp",
     "if (devices_[i].used && devices_[i].key == key) {\n                devices_[i].lastUsed = tick_;",
     "if (devices_[i].used && (key != 0)) {\n                devices_[i].lastUsed = tick_;", "core", False),
    ("B-Keep random address flag across HCI Reset", "patch/hci_filter.hpp",
     "dev.randomAddrInit = false;",
     "// omitted", "core", False),
    ("B-Mark early 0x2035 sent before 0x2036", "patch/hci_filter.hpp",
     "if (dev.handles[h].paramsSet)\n                    dev.handles[h].addrSent = true;",
     "dev.handles[h].addrSent = true;", "core", False),
    ("B-Skip cached address replay at 0x2039", "patch/hci_filter.hpp",
     "if (st.hasLastAddr) {\n                            memcpy(cmd + 4, st.lastAddr, 6);",
     "if (false && st.hasLastAddr) { memcpy(cmd + 4, st.lastAddr, 6);", "core", False),
    ("B-Replay 0x2035 for public address", "patch/hci_filter.hpp",
     "if ((st.ownAddrType == 1 || st.ownAddrType == 3) && !st.addrSent)",
     "if (!st.addrSent)", "core", False),
    ("B-Skip 0xE9 conflict check", "patch/bridge.hpp",
     "return code != nullptr && code[0] != 0xe9u;",
     "return code != nullptr;", "bridge", False),
    ("B-Take csLock on unrelated pages", "patch/bridge.hpp",
     "if (target == Binary::None || !csLock) {",
     "if (!csLock) {", "bridge", False),
    ("B-Hold hciLock during USB replay", "patch/bridge.hpp",
     "const HciPlan plan = hciFilter.inspect(\n                    reinterpret_cast<uintptr_t>(that), hciBuf, n);\n                IOLockUnlock(hciLock);",
     "const HciPlan plan = hciFilter.inspect(reinterpret_cast<uintptr_t>(that), hciBuf, n);",
     "bridge", False),
    ("B-Intercept non-MediaTek USB devices", "patch/bridge.hpp",
     "isTargetMtkDevice(static_cast<IOService *>(that))) {",
     "true) {", "bridge", False),
    ("B-Miss descriptor complete", "patch/bridge.hpp",
     "descriptor->complete(kIODirectionOut);",
     "// omitted", "bridge", False),
    ("B-Leak copyProperty reference", "patch/bridge.hpp",
     "obj->release();\n    return ok;",
     "return ok;", "bridge", False),
    ("B-Ignore short readBytes return", "patch/bridge.hpp",
     "return got <= n ? static_cast<uint32_t>(got) : 0;",
     "(void)got; return n;", "bridge", False),
    ("B-Ignore zero wLength in descriptor path", "patch/bridge.hpp",
     "if (wLength < 3) return 0;",
     "if (data != nullptr && wLength < 3) return 0;", "bridge", False),
    ("B-Update state with null provider", "patch/bridge.hpp",
     "if (hciLock && provider != nullptr && isOutboundClassHci(request) &&",
     "if (hciLock && isOutboundClassHci(request) &&", "bridge", False),
    ("B-Remap inactive interface", "patch/bridge.hpp",
     "if (!iface || iface->isInactive()) return;",
     "if (!iface) return;", "bridge", False),
    ("B-Leak csLock on destruction", "patch/bridge.hpp",
     "if (csLock) {\n            IOLockFree(csLock);\n            csLock = nullptr;\n        }",
     "csLock = nullptr;", "bridge", False),
    ("B3-Convert CVSD to 0x043D", "patch/esco_msbc.hpp",
     "if ((cmd[15] & 0x03u) != 0x03u) {",
     "if (false) {", "core", False),
    ("B3-Set mSBC PCM input bandwidth to 8000", "patch/esco_msbc.hpp",
     "putLe32(p + 24, 32000u);",
     "putLe32(p + 24, 8000u);", "core", False),
    ("B3-Modify ACL without checking HCI event length", "patch/esco_msbc.hpp",
     "if (actualBytes != 2u + static_cast<uint32_t>(ev[1])) return {};",
     "// omitted", "core", False),
    ("B3-Fail to restore 0x0428 in 0x0F Command Status", "patch/esco_msbc.hpp",
     "return {true, 4u, 0x28u};",
     "return {true, 4u, 0x3du};", "core", False),
    ("B3-Fail to map 0x2C airMode 5 to 3", "patch/esco_msbc.hpp",
     "if (ev[2] == 0u && ev[18] == 0x05u) {",
     "if (false) {", "core", False),
    ("B3-Treat busy 0x0A as permanent rejection", "patch/esco_msbc.hpp",
     "if (st == 0x01u || st == 0x11u || st == 0x12u)",
     "if (st != 0u)", "core", False),
    ("B3-Send 0x043D without event routing", "patch/bridge.hpp",
     "if (evtRouted)\n                        substitute =",
     "if (true)\n                        substitute =", "bridge", False),
    ("B3-Report 62 bytes for asynchronous 0x043D completion", "patch/bridge.hpp",
     "? EscoMsbcFilter::kScoSetupLen",
     "? EscoMsbcFilter::kEnhancedSetupLen", "bridge", False),
    ("B3-Ignore event process isolation", "patch/bridge.hpp",
     "!fromBluetoothd ||",
     "((void)fromBluetoothd, false) ||", "bridge", False),
    ("B3-Miss complete on event submission failure", "patch/bridge.hpp",
     "cleanupBuf->complete(kIODirectionIn);",
     "// omitted", "bridge", False),
]


def header(name):
    common = ("hci.hpp", "usb.hpp", "patch/rules.hpp", "patch/page_store.hpp")
    return Path("common" if name in common else "vendors/mediatek") / name


def copy_bt_tree(dest):
    for rel in ("hci.hpp", "mt7922.hpp", "usb.hpp",
                "patch/rules.hpp", "patch/page_store.hpp", "patch/hci_filter.hpp",
                "patch/esco_msbc.hpp", "patch/mt7922_tahoe.hpp", "patch/bridge.hpp"):
        out = dest / header(rel)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text((Path("bt") / header(rel)).read_text())


def run(folder):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    dest = folder / "bt"
    dest.mkdir()

    # 1. Module A mutations
    for title, old, new in loader_cases:
        copy_bt_tree(dest)
        hits = 0
        adapter = False
        for name in ("hci.hpp", "mt7922.hpp", "usb.hpp"):
            src = (Path("bt") / header(name)).read_text()
            hits += src.count(old)
            if old in src:
                adapter = name == "usb.hpp"
            (dest / header(name)).write_text(src.replace(old, new))
        if hits != 1:
            raise ValueError(f"Unexpected module A match count for {title}: {hits}")
        args = [usb_test(folder, folder)] if adapter else host(folder, folder, False)
        proc = subprocess.run(args, capture_output=True, timeout=10)
        if proc.returncode != -signal.SIGABRT or b"Assertion failed" not in proc.stderr:
            raise ValueError(f"Missing assertion for {title} {proc.returncode} {proc.stderr}")
        print(title, proc.stderr.decode().strip(), flush=True)

    # 2. Module B mutations
    ran_patch = 0
    for title, rel, old, new, which, allow_segv in patch_cases:
        copy_bt_tree(dest)
        src = (Path("bt") / header(rel)).read_text()
        if src.count(old) != 1:
            raise ValueError(f"Unexpected module B match count for {title}: {src.count(old)}")
        (dest / header(rel)).write_text(src.replace(old, new))
        if which == "core":
            exe = patch_core_test(folder, folder, sanitize="none")
        else:
            exe = patch_bridge_test(folder, folder, sanitize=False)
        proc = subprocess.run([exe], capture_output=True, timeout=10)
        caught_abort = (proc.returncode == -signal.SIGABRT and b"Assertion failed" in proc.stderr)
        caught_ro_fault = (allow_segv and proc.returncode in (-signal.SIGSEGV, -signal.SIGBUS))
        if not (caught_abort or caught_ro_fault):
            raise ValueError(f"Expected failure missing for {title} rc={proc.returncode} err={proc.stderr}")
        tag = "PROT_READ fault" if caught_ro_fault else proc.stderr.decode().strip()
        print(title, tag, flush=True)
        ran_patch += 1

    total = len(loader_cases) + ran_patch
    print(f"Assertions and read-only pages detected {total}/{total} mutations (module A {len(loader_cases)} + module B {ran_patch})")


if __name__ == "__main__":
    run(Path(sys.argv[1]))
