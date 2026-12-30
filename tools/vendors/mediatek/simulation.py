"""Test both Wi-Fi backends with host simulations only. No kernel modules are loaded."""
import re
import subprocess
import tempfile
from pathlib import Path
from tools.core import layers
from tools.vendors.mediatek import wifi, mt7922, firmware, mt76, scan
from tools.analysis import diagnostics, reference, region, simulation
from tools.apple import probe
from tools.core import upstream
from tools.core.common import BUILD, SAN, WARN, require, run

OUT = BUILD / "wifi-test"


def inputs(work):
    headers = wifi.sources(work, mt76.PLAN["revision"])
    plan = firmware.compile_plan(work)
    traces = firmware.compare(headers, plan)
    mt7922.data_object(work, plan[1], traces)
    probe.host_object(work, "wifi/vendors/mediatek/mt792x/abi/mt7922.rs")
    mt7922.host_capabilities(work)
    wifi.host(headers)
    mt7922.compare_wire(headers, work)
    mt7922.check_rings(headers, work, traces)
    return headers, plan[1]


def check_visit_sample(line):
    from tools.analysis.awdl_timeline import Operations
    _,_,hardware,clock,monitor,step,sequences,evidence,detail=line.split()
    visit=diagnostics.visit_probe(bytes.fromhex(hardware))
    timeline=diagnostics.clock_probe(bytes.fromhex(clock))
    meter=diagnostics.monitor_probe(bytes.fromhex(monitor))
    flow=diagnostics.step_probe(bytes.fromhex(step))
    wire=diagnostics.sequence_probe(bytes.fromhex(sequences))
    cost=diagnostics.cost_probe(bytes.fromhex(detail))
    direct=diagnostics.evidence_probe(bytes.fromhex(evidence))
    require(direct["generation"]==cost["generation"] and direct["sent"]==1 and direct["posted"] and
            direct["delivered"]>=2,"Missing direct TX/RX totals or system window evidence")
    # The collector supports older versions. Both current scan-free samples must export the new ring without spurious rejections.
    require(direct["version"]==4 and direct["afRejects"]==0 and not direct["afReject"],
            "Direct evidence version mismatch or unexpected announcement rejection outside scanning")
    require(cost["version"]==9 and flow["version"]==6,"Visit cost or direct step version mismatch")
    require(all("maxSleepUs" in c for c in cost["command"]),"Missing peak sleep time per poll")
    tuned,=[m for m in visit["mark"] if "stopUs" in m]
    listen,=[m for m in visit["mark"] if "returnByUs" in m]
    if tuned["toCh"]==6:
        require(any(r["resetWcid"]==14 and r["channel"]==6 for r in cost["mtTail"]) and
                any(r.get("headAgeUs",0)>0 and r.get("drainUs",0)>0 and
                    r["emptyUs"]-r["oldestUs"]>=90000 for r in cost["mtTail"]),
                "Missing channel 6 rebuild and drain latency")
    require(tuned["operation"]==listen["operation"] and
            listen["returnByUs"]-tuned["stopUs"]>=(21000 if tuned["toCh"]==6 else 17000),
            "Missing or misordered window closure and return deadline markers")
    require(visit["generation"]==flow["generation"]==wire["generation"]==cost["generation"] and
            len(flow["packet"])==len(cost["hwPacket"])==1 and
            {g["event"] for g in cost["guard"]}>={"syncStart","syncEnd","draining","drained","doze","wake"},
            "Missing cross-band or same-band packets or protection interval")
    packet,token=flow["packet"][0],cost["hwPacket"][0]
    require(packet["flags"]&32 and any(d["event"]=="admission" and
            d["eligible"]&d["queuedPeers"] and d["operation"]==packet["operation"]
            for d in flow["decision"]), "Off-channel unicast lacks a window notification or matching batch admission")
    data,=[t for t in visit["tx"] if t["serial"]==token["visitRow"]]
    require(token["life64Tu"]==1 and token["depth"]==2 and token["reserveUs"] and
            not token["aggregationAllowed"] and
            {r["sn"] for r in visit["rx"] if r["kind"]=="local"}=={11,12},
            "Incorrect TXD lifetime, initial direct depth or RX sequence at channel switch")
    require(data["kind"]=="data" and data["completed"] and
            all(data[k]==token[k] for k in ("boot","operation","token","rawWord","freeUs",
                                          "wcid","reportedWcid","hasPair","triesWritten","ring")) and
            bool(packet["flags"]&1)==(token["status"]==0),
            "Hardware tokens differ from per-frame visit completions")
    edges=wire["cacheEdge"]
    require([r["kind"] for r in edges]==["add","posted","update","posted"] and
            all(r["lifetime"]==packet["lifetime"] for r in edges) and
            edges[0]["key"]==edges[1]["key"]<edges[2]["key"]==edges[3]["key"]==packet["key"] and
            edges[2]["previousLife"]==packet["lifetime"] and
            edges[0]["slots"]==[161]*16 and edges[2]["slots"]==[listen["toCh"]]*16,
            "Unexpected 143/51 order for home-channel setup, same-generation update or delivery")
    wake,=[t for t in visit["tx"] if t["kind"]=="PM0" and t["operation"]==token["operation"]]
    for kind in ("PM1","PM0"):
        old,=[v for v in visit["tx"] if v["kind"]==kind and v["operation"]==token["operation"]]
        new,=[v for v in cost["homeTx"] if v["kind"]==kind and v["operation"]==token["operation"]]
        require(new["takeUs"]==old["freeUs"] and new["channel"]==161 and
                all(new[k]==old[k] for k in ("boot","token","ring","rawWord","hasPair","wcid","reportedWcid")),
                "Return timeline does not match original PM frames")
    require(any(t["kind"]=="announcement" and not t["operation"] and t["completed"] and
                t["channel"]==161 for t in cost["homeTx"]), "Missing home-channel announcement submission or completion")
    served=[g for g in cost["guard"] if g["event"]=="served" and g["operation"]==token["operation"]]
    require(wake["completed"] and wake["status"]==0 and not served and
            any(g["kind"] in ("cachedOff","powerOff") and g["operation"]==token["operation"]
                for g in cost["command"]), "Incorrect home-channel guard or power command ownership")
    require(all(packet[k]==token[k] for k in ("id","boot","session","operation")) and
            token["freeUs"]>=token["submitUs"]>=packet["submitUs"] and
            packet["postUs"]>=packet["deliverUs"]>=packet["completeUs"]>=token["freeUs"],
            "Packet trace does not match hardware tokens")
    require(meter["version"]==6 and meter["schedule129"]["accepted"] and "afPost" in meter and
            timeline["generation"]==meter["generation"]==visit["generation"] and
            {r["kind"] for r in visit["tx"]} >= {"PM1","PM0","data"} and
            {r["stage"] for r in visit["rx"] if r["queuedUs"] is not None} >= {"switchOut","switchBack"},
            "Channel switch probe and system snapshot disagree on generation or TX/RX events")
    entry=diagnostics.TimingJournal().sample(dict(candidate="host",state="linked",board=dict(boots=1),
                                                clockProbe=timeline,monitorProbe=meter,mtVisit=visit))
    row,=Operations().consume(entry)
    require(any(c["stage"]=="rlm" and c["status"]==0 and c["toCh"]==161 for c in row["priorCommands"])
            and row["homePrepareUs"] is not None and row["windows"][0]["call43Us"]
            and row["switchToPm0Us"] is not None and row["oldCh"]==row["home"]==row["programmedCh"]==161,
            "Incomplete home preparation, window, peer setup or return timeline")
    if row["target"]==149:
        require([c["stage"] for c in row["commands"] if c["stage"] in
                 ("pathOut","switchOut","pathBack","switchBack")]==["switchOut","switchBack"],
                 "Same-band visits must switch both ways and reuse the RX path")
        require(len(row["reuse"])==1 and row["reuse"][0]["programmedCh"]==161 and
                row["moveUs"]<=row["reuse"][0]["atUs"]<=row["endMoveUs"] and
                not any(c["stage"]=="rlm" for c in row["commands"]), "Invalid same-band reuse or peer removal evidence")
        require((row["miss"],row["ack"])==(1,0) and row["queueWaitUs"]>=65000 and
                row["lastTx"]["hasPair"] is False, "Failure without PAIR did not map to the original visit")
    else:
        expected=["staRemove","bssRemove","pathOut","switchOut","bssAdd","rlm",
                  "staCreate","staAssociate","pathBack","switchBack"]
        require(row["target"]==6 and row["pending"] and (row["miss"],row["ack"])==(0,1) and
                not row["reuse"] and [c["stage"] for c in row["commands"]]==expected and
                all(c.get("status")==0 and "doneUs" in c for c in row["commands"]),
                "Unexpected home teardown, band switch, announcement drain or rebuild order")


def check_home_echo_sample(data):
    trace=diagnostics.echo_probe(data)
    rows=trace["echo"]
    require(len(rows)==19 and all(r["run"]==0x54455354 for r in rows)
            and len({r["owner"] for r in rows})==1, "Echo probe mixed unrelated traffic or sessions")
    for seq in range(1,5):
        events=[r for r in rows if r["seq"]==seq]
        order=["offer","complete"]+([] if seq==1 else ["reorder"])+["deliver","input"]
        require([e["stage"] for e in events]==order and events[1]["result"]=="confirmed"
                and events[-2]["expired"]==(seq==4), "Invalid echo submission, completion or delivery reason")
    reorder=[r for r in rows if r["stage"]=="reorder"]
    require([(r["retry"],r["moreData"]) for r in rows if r["stage"]=="deliver"]==
            [(False,False)]*3+[(True,True)],"Infrastructure echo lost Retry or More Data flags")
    require(all(r["ring"]==2 and r["hwTick"] is not None for r in reorder) and
            [(r["hwTick"]-reorder[0]["hwTick"])%2**32 for r in reorder]==[0,1250,1900] and
            reorder[1]["source"]=="mapped", "Raw echo RX tick differs from the calibrated result")
    require([(r["seq"],r["sn"],r["head"],r["next"],r["held"],r["retry"]) for r in reorder]==[
        (3,0,4095,4095,True,False),(2,4095,4095,1,False,False),(4,2,1,1,True,True)] and
        [r["seq"] for r in rows if r["stage"]=="input"]==[1,2,3,4] and
        rows[-2]["atUs"]-reorder[-1]["atUs"]>=100000, "Incorrect echo reorder wrap, gap fill or timeout decoding")


def check_home_sample(line):
    _,name,data=line.split()
    cost=diagnostics.cost_probe(bytes.fromhex(data))
    if name in ("home-early","home-same","home-failed"):
        failed=name=="home-failed"
        wakes=[r for r in cost["homeTx"] if r["kind"]=="PM0"]
        require(len(wakes)==1+failed and all(w["rx2"]["peak"]>=2 and w["rx2"]["atReceipt"]>=2
                and w["rx2"]["peakBeforeReceipt"]==2 and not w["rx2"]["atSubmit"]
                and w["rx2"]["samePollPeak"]==(2 if name=="home-same" or failed and i==0 else 0)
                and w["rx2"]["deferredChecks"]>0 and w["rx2"]["samples"]>=3 and w["rx2"]["softwareRetry"]==bool(i)
                for i,w in enumerate(wakes)), "Buffered RX2 prefix leaked across PM0 attempts")
        rows=cost["homeRx"]
        require(len(rows)==8 and rows[0]["context"]["pagesBefore"]==wakes[0]["rx2"]["pagesBefore"]
                and [v["sn"] for v in rows]==list(range(3585,3593)) and
                all(r["seq"]==i+185 and r["run"]==0x54455354 and r["channel"]==161 and
                    r["reject"]==("permission" if failed and i<2 else None)
                    for i,r in enumerate(rows)), "Invalid echo IDs, rejection or replay boundary for the first two return frames")
        require(all(r["context"]["previousDataUs"]==l["takeUs"] and
                    r["context"]["pagesBefore"]>l["context"]["pagesBefore"]
                    for l,r in zip(rows,rows[1:]) if not failed or r["seq"]!=187),
                "Home frame or RX2 counters did not advance")
        return
    if name=="home-rx":
        sent=cost["homeTx"]
        require([x["seq"] for x in sent]==[1,2,3,4] and
                all(x["kind"]=="echo" and x["run"]==0x54455354 and x["channel"]==161 and
                    x["wcid"] and not x["status"] for x in sent),
                "Echo TX tags differ from infrastructure TX_FREE completion order or identity")
        rows=cost["homeRx"]
        require([(v["seq"],v["sn"],v["head"],v["reject"]) for v in rows]==[
            (1,0,None,None),(3,0,4095,None),(2,4095,4095,None),(4,2,1,None),(0,2,3,"invalid")] and
            all(v["channel"]==161 and v["run"]==0x54455354 for v in rows[:4]) and
            rows[3]["retry"] and rows[3]["moreData"] and not rows[-1]["run"],
            "Accepted and rejected home downlink frames share an identity or RX timestamp")
        if cost["version"]>=7:
            require(all(r["context"]["previousTick"]==l["hwTick"] and
                        r["context"]["previousTid"]==0 and r["context"]["previousDataUs"]==l["takeUs"]
                        for l,r in zip(rows[1:],rows[2:])) and
                    rows[-1]["context"]["emptyCheckUs"]>=rows[3]["takeUs"]+90000 and
                    rows[-1]["context"]["stationSubmitUs"]==rows[1]["context"]["stationSubmitUs"] and
                    rows[1]["context"]["stationSubmitUs"]>=sent[-1]["submitUs"],
                    "Missing idle RX2 empty-ring sample, last uplink or adjacent AP frame ticks")
        return
    first,pair=cost["scanPart"]
    require([(p["first"],p["second"],p["idle0"],p["scan0"],p["scan1"]) for p in (first,pair)]==
            [(1,0,17,33,None),(6,11,23,295,33)] and first["takeUs"]-first["queuedUs"]>=180000 and
            all(p["home"]==161 and p["requestedMs"]==20 and p["awayMs"]==110 and
                not (p["dwell"] or p["minimum"] or p["timeout"]) and p["drainedUs"]-p["matchedUs"]>=10000
                for p in (first,pair)), "Scan command, firmware completion and post-scan drain events are missing or conflated")
    require(len(cost["homeTx"])==2 and cost["homeTx"][1]["takeUs"]-cost["homeTx"][1]["submitUs"]>=3900 and
            all(w["kind"]=="scanWake" and s["scanOp"]==w["operation"] and s["readyUs"]<=w["submitUs"]<=
                w["takeUs"]<=w["handledUs"]<=s["returnedUs"] for s,w in zip((first,pair),cost["homeTx"])),
            "Cannot match associated scan slices to home-channel PM0 returns")


def check_samples(samples, personal=False, *, events=True, radio_probe=False, ht20=False,
                  vht80=False, he80=False, ba_probe=False):
    saw_late = False
    saw_return = False
    aggregated = []
    modes = {}
    coverage = diagnostics.Coverage()
    phases = ("wrong", "personal", "rotation", "renewed", "switched", "addressed", "resumed") if personal else (
        "linked", "sleep", "off")
    for line in samples.splitlines():
        if line.startswith(("WA-SNAPSHOT home-rx ","WA-SNAPSHOT home-scan ",
                            "WA-SNAPSHOT home-early ","WA-SNAPSHOT home-same ","WA-SNAPSHOT home-failed ")):
            check_home_sample(line)
            continue
        if line.startswith("WA-SNAPSHOT home-echo "):
            check_home_echo_sample(bytes.fromhex(line.split()[2]))
            continue
        if line.startswith("WA-SNAPSHOT visits "):
            check_visit_sample(line)
            continue
        if line.startswith("WA-SNAPSHOT retained-six "):
            cost=diagnostics.cost_probe(bytes.fromhex(line.split()[2]))
            require(any(r["channel"]==6 for r in cost["mtTail"]) and
                    not any(r["resetWcid"] for r in cost["mtTail"]),
                    "Preserved-table visit lacks a channel 6 drain or unexpectedly reset the WCID")
            continue
        if line.startswith("WA-SNAPSHOT ba-visit "):
            visit=diagnostics.visit_probe(bytes.fromhex(line.split()[2]))
            require(any(t["kind"]=="baAction" and t["completed"] and t["status"]==0 for t in visit["tx"]),
                    "Direct BA action snapshot did not decode as baAction")
            continue
        if line.startswith("WA-SNAPSHOT attach "):
            boot=diagnostics.first_boot(bytes.fromhex(line.split()[2]))
            require(boot["owner"]==2 and boot["fwState"]==3 and boot["chip"]==0x7922
                    and boot["giveUs"]==2000 and boot["takeUs"]==5000 and boot["resetState"]==1
                    and boot["checkedUs"]<=boot["masterUs"]<=boot["dmaUs"]<boot["romUs"]<boot["readyUs"]
                    and boot["ready"]==3, "Initial takeover timing differs between the hardware model and the checker")
            continue
        if not line.startswith("WA-SNAPSHOT "):
            continue
        _, state, front, board, hardware, traffic, *extra = line.split()
        n = diagnostics.snapshot(bytes.fromhex(front), diagnostics.FRONT)
        b = diagnostics.snapshot(bytes.fromhex(board), diagnostics.SESSION)
        hw = diagnostics.snapshot(bytes.fromhex(hardware), diagnostics.MTK)
        require(hw.get("irqActive") == int(events and b["online"]) and bool(hw["irqEdges"]) == events and
                not (hw["irqStatus"] & ~0x400005) and not hw["wrongPeer"],
                "Incorrect runtime interrupt, shutdown state or TX ownership")
        t = diagnostics.snapshot(bytes.fromhex(traffic), diagnostics.TRAFFIC_PULL)
        require(len(extra) == int(radio_probe)+2*int(ba_probe),
                "TX/RX probes differ from host test build flags")
        if ba_probe:
            ba = diagnostics.snapshot(bytes.fromhex(extra[-2]), diagnostics.BA)
            raw = diagnostics.snapshot(bytes.fromhex(extra[-1]), diagnostics.MTK_BA)
            require(ba["generation"] == raw["generation"] == b["generation"], "Negotiation probe and device snapshot are out of sync")
            diagnostics.check_ba(b, ba, raw)
        if state in ("ht-low", "ht-high"):
            if ba_probe:
                require(ba["offered"] == 255 and ba["beacon"] == ba["association"] == ba["txMask"] ==
                        ba["txOk"] == ba["singles"] == ba["requests"] == ba["responses"] ==
                        raw["requests"] == raw["responses"] == 1 and not ba["unmatched"] and
                        not raw["malformed"], "Missing aggregation response in device, protocol or publication path")
            expected_version = 5 if he80 else 4 if vht80 else 3
            require(personal and ht20 and b["version"] == expected_version and b["generation"] == n["generation"] ==
                    t["generation"] == hw["generation"] and n["channel"] == (1 if state == "ht-low" else 161)
                    and n["authorized"] and b["renewals"] == 1 and b["htMcs"] == 255
                    and b["wmm"] == b["txBa"] == b["rxBa"] == b["txRequest"] == b["rxRequest"] ==
                    b["txGranted"] == b["rxGranted"] == b["rxDetails"] == b["rxAmpdu"] ==
                    b["rxDiscarded"] == 1
                    and b["rxQos"] == b["rxWindow"] == 2 and b["txQos"] == 151 and b["txEligible"] == 150,
                    "Dual-band aggregation state differs from frames received by the simulated AP and frontend")
            if he80:
                if state == "ht-high":
                    require(b["phyMode"] == 3 and b["widthMHz"] == 80 and b["centerChannel"] == 155
                            and b["streams"] == 2 and b["htMcs2"] == 255
                            and b["vhtRxMcs"] == 0xfffa and b["vhtTxMcs"] == 0xfffa
                            and b["heRxMcs"] == 0xfffa and b["heTxMcs"] == 0xfffa
                            and b["bssColor"] == 27 and b["txBudget"] == 64
                            and b["rxHe"] == 1 and b["rxWide80"] == 1 and b["rxTwoStream"] == 1,
                            "Invalid 5 GHz HE80 2SS negotiation, dynamic quota or hardware RX evidence")
                else:
                    require(b["phyMode"] == 3 and b["widthMHz"] == 40 and b["centerChannel"] == 3
                            and b["streams"] == 2 and b["htMcs2"] == 255
                            and b["heRxMcs"] == 0xfffa and b["heTxMcs"] == 0xfffa
                            and b["bssColor"] == 19 and b["txBudget"] == 32
                            and b["rxHe"] == 1 and b["rxWide40"] == 1 and b["rxTwoStream"] == 1,
                            "Invalid 2.4 GHz HE40 2SS negotiation, dynamic quota or hardware RX evidence")
            elif vht80:
                if state == "ht-high":
                    require(b["phyMode"] == 2 and b["widthMHz"] == 80 and b["centerChannel"] == 155
                            and b["streams"] == 2 and b["htMcs2"] == 255
                            and b["vhtRxMcs"] == 0xfffa and b["vhtTxMcs"] == 0xfffa
                            and b["rxVht"] == 1 and b["rxWide80"] == 1 and b["rxTwoStream"] == 1,
                            "Invalid 5 GHz VHT80 2SS negotiation or hardware RX evidence")
                else:
                    require(b["phyMode"] == 1 and b["widthMHz"] == 40 and b["centerChannel"] == 3
                            and b["streams"] == 2 and b["htMcs2"] == 255
                            and b["rxWide40"] == 1 and b["rxTwoStream"] == 1,
                            "Invalid 2.4 GHz HT40 2SS negotiation or hardware RX evidence")
            else:
                require(b["rxHt20"] == 1, "Invalid HT20 hardware RX evidence")
            aggregated.append(state)
            continue
        if radio_probe:
            radio = diagnostics.radio_snapshot(bytes.fromhex(extra[-1]))
            require(radio["version"] == 5 and radio["generation"] == b["generation"],
                    "Radio probe version or device snapshot out of sync")
            if state == "return-rx":
                recent = radio["recent"]
                require(personal and not saw_return and recent and radio["bins"], "Return RX snapshot content or count mismatch")
                edge = radio["bins"][-1]
                require(recent["pathUs"] == 3000 and recent["switchUs"] == 12000
                        and edge["hostGapUs"] >= 1024000 and edge["retryOrigin"] == 4 and edge["retryTrail"] == 16
                        and edge["leftPhase"] == 5 and edge["leftResult"] == 5 and edge["leftRing"] == 2
                        and edge["leftFrameBytes"] == 1532 and edge["leftPageBytes"] == 1580
                        and edge["leftVector"] == 0x8000 and edge["leftSignal"] == -46
                        and edge["rightPhase"] == edge["rightResult"] == edge["resumePnStep"] == 1,
                        "Checker missed the original frame, same-sequence retry or subsequent delivery during return")
                saw_return = True
                continue
            if state == "late":
                first = radio["first"]
                require(not personal and not saw_late and radio["home"] == 1 and first == radio["expired"]
                        and first["flags"] == 383 and first["terminalUs"] >= 400000
                        and 0 < first["initialHomeUs"] <= first["waitUs"] <= first["ageUs"]
                        and first["eventUs"] > first["terminalUs"] and radio["recent"]["flags"] == 127
                        and first["inReadyPrefix"] is False and first["eventLane"] == 4
                        and first["pmCount"] == 3 and first["pmPaired"] and not first["pmStatus"]
                        and sum(s["pmResults"] for s in radio["bins"]) == 2
                        and all(s["pmCount"] == 3 for s in radio["bins"] if s["pmResults"])
                        and first["fwSize"] == 476 and first["fwVersion"] == 4 and first["fwCompleted"] == 1
                        and radio["recent"]["channel"] == 161
                        and sum(s["pmOk"] for s in radio["bins"]) == 2
                        and sum(s["accepted"] for s in radio["bins"]) > 0,
                        "Radio probe conflated the initial timeout, subsequent success and restored traffic")
                saw_late = True
                continue
        linked = state not in ("wrong", "sleep", "off")
        require(not (t["pushes"] or t["busy"] or t["outputErrors"]) and
                t["dequeued"] == t["accepted"] + t["malformed"] + t["refused"] and
                t["starts"] == t["stops"] + int(linked) and
                t["resumes"] <= t["signals"] <= t["pauses"] and t["depth"] <= t["peak"],
                "Invalid pull mode, TX ownership or backpressure counters")
        # The final shutdown snapshot follows posting but precedes asynchronous receipt. Check all completions after recovery.
        in_flight = int(state in ("off", "sleep"))
        require(state in phases and state not in modes and
                n["version"] == 4 and n["latencyCalls"] >= n["associateCalls"] == n["joins"] and
                n["firmwarePosts"] == n["firmwareReceived"] > 0 and
                n["linkUps"] == n["linkDowns"] + int(linked) and not n["linkPending"] and
                n["fastLaneCalls"] == n["connects"] and
                # Two runs before off shut down just after association. switched receives only a delayed ACK from the previous network.
                n["linkDoneCalls"] == n["connects"] - {"off": 2, "switched": 1}.get(state, 0) and
                not n["fastLaneCode"] and not n["linkDoneCode"] and
                n["readyPosts"] > 0 and n["readyPosts"] + n["downPosts"] == n["availabilityReceived"] + in_flight and
                n["generation"] == b["generation"] == t["generation"] and
                hw["generation"] == b["generation"] and hw["pages"] == 470 and n["paired"] and n["state"] == 6 and not t["flags"] and
                b["phase"] == (4 if linked else 0) and n["authorized"] == linked and
                b["online"] == (state not in ("off", "sleep")) and
                bool(n["epoch"] & 1) == (state == "sleep") and n["enabled"] == (state != "off"),
                "System snapshot differs from host state")
        modes[state] = n["session"]
        if not personal:
            continue
        require(n["posted"] == n["received"] and n["joins"] == n["joinReplies"] and
                not n["joining"] and not n["postErrors"] and not t["inputErrors"] and
                b["boots"] == (2 if state == "resumed" else 1), "Invalid personal network notification or device generation")
        coverage.update(dict(front=n, board=b, state="linked" if linked else "disconnected",
                             twoWayIP=bool(n["tx4"] and n["rx4"]), ipv4=False, dhcpLease=False))
        require(("renewal" in coverage.seen) == (state in phases[3:]), "No fresh TX/RX after rekey")
        if state == "wrong":
            require(n["lastCause"] == 10 and not any((b["pair"], b["group"], t["input"], n["session"])),
                    "Premature authorization after invalid credentials")
            continue
        changed = state in ("switched", "addressed")
        require(n["session"] and n["channel"] == (6 if changed or state == "resumed" else 161)
                and n["protection"] == 2 and bool(n["switched"]) == changed and
                b["pair"] == n["connects"] and b["renewals"] == (state != "personal")
                and b["group"] == b["pair"] + b["renewals"], "WPA2 authorization or rekey accounting mismatch")
        if state == "switched":
            require(t["purged"] == 2 and n["dhcpRx"] == 1 and
                    not any((n["dhcpAck"], n["tx4"], n["rx4"])), "Network switch reused an old packet or address")
        else:
            require(n["dhcpAck"] == 1 and n["tx4"] and n["rx4"], "Missing current lease or IP round trip")
    require(tuple(modes) == phases and saw_late == (radio_probe and not personal)
            and saw_return == (radio_probe and personal), "Incomplete device task snapshot")
    require(aggregated == (["ht-low", "ht-high"] if personal and ht20 else []), "Incomplete aggregation snapshot")
    if personal:
        require(coverage.seen == {"retry", "renewal", "switch", "low", "high", "wake"},
                f"Hardware diagnostics misread driver snapshots: {coverage.seen}")
        require(modes["personal"] == modes["rotation"] == modes["renewed"] < modes["switched"] ==
                modes["addressed"] < modes["resumed"], "Session ID differs from network switch order")


def compare_ba(headers, work):
    _, files = mt76.inventory(mt76.PLAN["revision"])
    (headers / "ba.inc").write_bytes(
        firmware.excerpt(files, "mt76_connac_mcu.h",
                            [(356, 365), (734, 754), (835, 893), (1026, 1043)]) +
        firmware.excerpt(files, "mt76_connac_mcu.c", [(1149, 1191), (1305, 1321)]))
    upstream = headers / "ba-linux"
    run("xcrun", "clang", "-std=gnu11", "-O1", *SAN, *WARN, "-Wno-unused-parameter",
        "-I", headers, "tests/wifi/vendors/mediatek/mt76/ba.c", "-o", upstream)
    trace = run(upstream, stdout=subprocess.PIPE, timeout=15).stdout
    run(mt7922.compile_host(headers, work, ["tests/wifi/vendors/mediatek/ba.cpp"], "ba-test"), input=trace)


def compare_phy(headers, work, control):
    _, files = mt76.inventory(mt76.PLAN["revision"])
    (headers / "phy.inc").write_bytes(
        firmware.excerpt(files, "mt76_connac.h", [(56, 70), (318, 336)]) +
        firmware.excerpt(files, "mt76_connac_mcu.h", [
            (327, 343), (367, 400), (410, 447), (698, 716), (756, 761), (791, 799),
            (835, 893), (924, 963), (987, 1025), (1700, 1717)]) +
        firmware.excerpt(files, "mt76_connac_mcu.c", [(674, 1092), (1388, 1440), (1503, 1529), (1530, 1610)]) +
        firmware.excerpt(files, "mt7921/mcu.c", [(893, 950)]))
    upstream = headers / "phy-linux"
    run("xcrun", "clang", "-std=gnu11", "-O1", *SAN, *WARN, "-Wno-unused-parameter",
        "-I", headers, "tests/wifi/vendors/mediatek/mt76/phy.c", "-o", upstream)
    trace = run(upstream, stdout=subprocess.PIPE, timeout=15).stdout
    run(mt7922.compile_host(headers, work, [control, "tests/wifi/vendors/mediatek/phy.cpp"], "phy-test"), input=trace)


def compare_edca(headers, work):
    revision = mt76.PLAN["revision"]
    _, files = mt76.inventory(revision)
    source = upstream.read("linux", "include/net/mac80211.h")
    for i, queue in enumerate(("VO", "VI", "BE", "BK")):
        require(re.search(rb"IEEE80211_AC_" + queue.encode() + rb"\s*=\s*" + str(i).encode() + b",", source),
                "mac80211 queue numbers changed. Review the mapping.")
    (headers / "edca.inc").write_bytes(
        firmware.excerpt(files, "mt76_connac.h", [(338, 342)]) +
        firmware.excerpt(files, "mt792x_core.c", [(298, 309)]) +
        firmware.excerpt(files, "mt7921/mcu.c", [(702, 794)]))
    binary = headers / "edca-linux"
    run("xcrun", "clang", "-std=gnu11", "-O1", *SAN, *WARN,
        "-I", headers, "tests/wifi/vendors/mediatek/mt76/edca.c", "-o", binary)
    trace = run(binary, stdout=subprocess.PIPE, timeout=15).stdout
    run(mt7922.compile_host(headers, work, ["tests/wifi/vendors/mediatek/edca.cpp"], "edca-test"), input=trace)


def simulate(work, headers, *, extra_flags):
    layers.check()
    compare_edca(headers, work)
    compare_ba(headers, work)
    # Match the kernel build by excluding upstream register headers from the device assembly layer.
    run("xcrun", "clang++", "-x", "c++", "-std=c++17", "-Iwifi", "-I.", "-fsyntax-only", "-",
        input=b'#include "targets/mediatek/board.hpp"\n')
    run(mt7922.compile_host(headers, work, ["tests/wifi/contract/media.cpp"], "media-test"))
    vht80 = "-DWA_VHT80" in extra_flags
    he80 = "-DWA_HE80" in extra_flags
    for country in ("00", "CN"):
        region.write(work, country, True, "region_" + country, bandwidth=80 if (vht80 and country == "CN") else 20)
    scan_plan = probe.host_object(work, "wifi/frontends/apple/tahoe/abi/scan_plan.rs")
    menu, station, _ = scan.reference_traces(headers)
    control = probe.host_object(work, "wifi/bridge/control.rs")
    run(mt7922.compile_host(headers, work, [scan_plan, control, "tests/wifi/vendors/mediatek/plan.cpp"], "plan-test"), input=menu + station)
    compare_phy(headers, work, control)
    run(mt7922.compile_host(headers, work, [control, "tests/wifi/contract/control.cpp"], "control-test"))
    base = [*mt7922.SOURCES, "wifi/targets/mediatek/images.cpp", work / "images.o", work / "mt7922.o"]
    run(mt7922.compile_host(headers, work, [*base, "tests/wifi/vendors/mediatek/resident.cpp"], "resident-test"))
    print("Resident PCI, firmware, DMA queue and failure cleanup checks passed")
    rx = probe.host_object(work, "wifi/vendors/mediatek/mt792x/abi/receive.rs")
    active = [*base, control, rx, "wifi/vendors/mediatek/mt792x/interrupt.cpp",
              "wifi/vendors/mediatek/mt792x/pipe.cpp", "wifi/vendors/mediatek/mt792x/scan_run.cpp",
              "wifi/vendors/mediatek/mt792x/station.cpp"]
    extra = list(extra_flags)
    run(mt7922.compile_host(headers, work, [*active, "tests/wifi/vendors/mediatek/scan.cpp"], "station-scan", extra))

    active.append("wifi/vendors/mediatek/mt792x/transmit.cpp")
    run(mt7922.compile_host(headers, work, [*active, "tests/wifi/vendors/mediatek/transmit.cpp"], "station-tx", extra))
    ba_probe = "-DWA_BA_PROBE" in extra
    cfg = ()
    if ba_probe:
        cfg += ("--cfg", "wa_ba_probe")
    wifi_obj = probe.host_object(work, "wifi/bridge/wifi.rs", cfg=cfg)
    run(mt7922.compile_host(headers, work, [wifi_obj, "tests/wifi/contract/wifi.cpp"], "wifi-test"))
    active += [wifi_obj, "wifi/bridge/client.cpp", "wifi/bridge/aggregation.cpp", "wifi/bridge/coordinator.cpp", "wifi/bridge/visit.cpp", "wifi/targets/mediatek/machine.cpp"]
    if reference.discovery(extra):
        discovery = probe.host_object(work, "wifi/bridge/discovery.rs",
                         cfg=("--cfg", "wa_event_probe") if "-DWA_EVENT_PROBE" in extra else ())
        active += [discovery, "wifi/bridge/discovery_work.cpp", "wifi/bridge/direct_aggregation.cpp",
                   "wifi/frontends/apple/tahoe/discovery.cpp"]
    run(mt7922.compile_host(headers, work, [*active, "tests/wifi/vendors/mediatek/open.cpp"], "open-test", extra))
    join = probe.host_object(work, "wifi/frontends/apple/tahoe/abi/join.rs")
    tahoe = probe.host_object(work, "wifi/frontends/apple/tahoe/abi/tahoe.rs")
    active += [join, scan_plan, tahoe, "wifi/frontends/apple/tahoe/console.cpp",
               "wifi/frontends/apple/tahoe/engine.cpp"]
    active += ["wifi/targets/mediatek/board.cpp"]
    run(mt7922.compile_host(headers, work, [control, wifi_obj, join, tahoe, "tests/wifi/contract/console.cpp"], "console-test", extra))
    run(mt7922.compile_host(headers, work, [*active, "tests/wifi/vendors/mediatek/board.cpp"], "board-test", extra))
    mocks = simulation.software(work, extra)
    print("Simulated MT7922 backend")
    for sanitizer, options in (("address", SAN), ("thread", ["-fsanitize=thread", "-fno-omit-frame-pointer"])):
        driver = mt7922.compile_host(headers, work, [*active, "tests/wifi/vendors/mediatek/platform.cpp"],
                                      "platform-" + sanitizer, ["-I", mocks, *extra], options)
        samples = run(driver, timeout=30, text=True, stdout=subprocess.PIPE).stdout
        require(samples.count("WA-SNAPSHOT visits ")==2*int("-DWA_AWDL" in extra and "-DWA_EVENT_PROBE" in extra),
                "Missing same-band or cross-band samples, or probe data present while disabled")
        require(samples.count("WA-SNAPSHOT retained-six ")==int("-DWA_AWDL" in extra and "-DWA_EVENT_PROBE" in extra),
                "Missing preserved-table visit snapshot or probe data present while disabled")
        require(samples.count("WA-SNAPSHOT ba-visit ")==int("-DWA_AWDL" in extra and "-DWA_EVENT_PROBE" in extra),
                "Missing direct BA action snapshot or probe data present while disabled")
        for name in ("home-echo","home-rx","home-scan","home-early","home-same","home-failed"):
            require(samples.count("WA-SNAPSHOT "+name+" ")==int("-DWA_AWDL" in extra and "-DWA_EVENT_PROBE" in extra),
                    "Missing home-channel snapshot or probe data present while disabled")
        require(samples.count("WA-SNAPSHOT attach ")==int("-DWA_EVENT_PROBE" in extra),
                "Initial takeover snapshot differs from probe configuration")
        check_samples(samples, events="-DWA_RUNTIME_MSI" in extra,
                      radio_probe="-DWA_RADIO_PROBE" in extra, vht80=vht80, he80=he80, ba_probe=ba_probe)
        for line in samples.splitlines():
            if not line.startswith("WA-SNAPSHOT "):
                print(sanitizer, line)
    auth, software = simulation.authenticated(work, mocks, extra)
    target = mt7922.compile_host(headers, work, [*active, *auth, "tests/wifi/vendors/mediatek/secure.cpp"],
                                  "secure-test", ["-I", mocks, "-Wl,-dead_strip", *extra])
    reference.check_offline(target)
    print("Software backend with hostap")
    run(software, timeout=30)
    print("Simulated MT7922 backend with hostap")
    samples = run(target, timeout=30, text=True, stdout=subprocess.PIPE).stdout
    check_samples(samples, personal=True, events="-DWA_RUNTIME_MSI" in extra,
                  radio_probe="-DWA_RADIO_PROBE" in extra, ht20="-DWA_RX_BA" in extra,
                  vht80=vht80, he80=he80, ba_probe=ba_probe)
    for line in samples.splitlines():
        if not line.startswith("WA-SNAPSHOT "):
            print(line)


def check(*, directory=OUT, extra_flags):
    directory.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        work = Path(tmp)
        headers, _ = inputs(work)
        simulate(work, headers, extra_flags=extra_flags)
