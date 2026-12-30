import contextlib
import io
import json
import plistlib
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from tools.analysis import diagnostics as status


def blob(fields, **values):
    assert values.keys() <= set(fields)
    version = (8 if fields == status.DISCOVERY else 7 if fields == status.DISCOVERY_V7 else
               6 if fields == status.DISCOVERY_V6 else
               5 if fields in (status.SESSION_HE, status.DISCOVERY_V5) else
               4 if fields in (status.FRONT, status.SESSION_VHT, status.WCL, status.DISCOVERY_V4) else
               3 if fields in (status.FRONT_V3, status.SESSION_HT, status.WCL_V3, status.DISCOVERY_V3) else
               2 if fields in (status.FRONT_V2, status.TRAFFIC_PULL, status.SESSION, status.MTK_EVENTS, status.WCL_V2,
                               status.DISCOVERY_V2, status.MTK_DIRECT, status.SCAN) else 1)
    return struct.pack(f"<{len(fields)}I", *(dict(version=version, **values).get(k, 0) for k in fields))


class StationStatus(unittest.TestCase):
    def test_roam_snapshot(self):
        sample=struct.pack("<4I2i9I2i",1,2,11,3,-75,10,5,3,2,3,1,1,1,415,8,-76,8)
        parsed=status.roam_probe(sample)
        self.assertEqual((parsed["trigger"],parsed["delta"],parsed["rollback"],parsed["elapsedMs"]),
                         (-75,10,1,415))
        with self.assertRaises(ValueError):
            status.roam_probe(sample[:-1])

    def test_scan_action_rejects(self):
        base=144+64*384+128*64+64*56+64*32
        def probe(version,count):
            blob=bytearray(base+(8+16*32 if version==4 else 0))
            struct.pack_into("<II",blob,0,version,1)
            if version==4:
                struct.pack_into("<Q",blob,base,count)
                for i in range(count):
                    struct.pack_into("<QQIIHHI",blob,base+8+(i%16)*32,1000+i,42 if i%2 else 0,
                                     1,4,3 if i%2 else 0,6 if i%2 else 36,5 if i%2 else 6)
            return status.evidence_probe(bytes(blob))
        def sample(view):
            return dict(candidate="fixture",board=dict(boots=1),state="running",evidenceProbe=view,
                        clockProbe=dict(generation=1,stampUs=1000+view.get("afRejects",0),slots=0,changes=0,
                                        samples=0,session=1,slot=[],change=[],sample=[]))
        journal=status.TimingJournal()
        self.assertNotIn("afReject",journal.sample(sample(probe(3,0))))
        view=probe(4,17)
        rows=journal.sample(sample(view))["afReject"]
        self.assertEqual(len(rows),16)
        self.assertEqual(rows[0],dict(serial=2,atUs=1001,scanOp=42,boot=1,peer=4,
                                     kind=3,channel=6,reason="scanTagged"))
        self.assertEqual(rows[-1],dict(serial=17,atUs=1016,scanOp=0,boot=1,peer=4,
                                      kind=0,channel=36,reason="noGrant"))
        last=journal.sample(sample(probe(4,18)))
        self.assertEqual(last["afReject"],[dict(rows[0],serial=18,atUs=1017)])
        self.assertEqual(last["unobserved"]["afReject"],0)
        self.assertIsNone(journal.sample(sample(probe(4,18))))

    def test_ba_reset_and_discard(self):
        base=144+64*384
        blob=bytearray(base+128*64+64*56+64*32)
        struct.pack_into("<8I",blob,0,3,1,0,2,0,64,0,4095|(7<<12))
        struct.pack_into("<Q",blob,32+7*8,120)
        struct.pack_into("<4Q8I",blob,base,101,245,12,0,1,1,0,0,247,10,0,1)
        struct.pack_into("<4Q8I",blob,base+64,102,246,12,14,1,1,0,0,0,14,0,(2<<16)|3)
        result=status.evidence_probe(bytes(blob))
        self.assertEqual(result["lastEntryFull"],dict(sn=4095,tid=7))
        close,drop=result["baEvent"]
        self.assertEqual((close["beforeEpoch"],close["afterEpoch"]),(12,0))
        self.assertEqual((drop["action"],drop["reason"],drop["beforeEpoch"],drop["afterEpoch"]),
                         ("delete","superseded",12,14))

    def test_direct_miss_and_legacy_layout(self):
        data=bytearray(94792+256*64)
        struct.pack_into("<I",data,0,9)
        struct.pack_into("<I",data,91716,1)
        struct.pack_into("<5Q4I2H4B",data,94792,1,3018,100,450,88,1,2,19112,
                         7<<16|1<<13|3,7,14,14,6,32,3)
        miss,=status.cost_probe(bytes(data))["mtMiss"]
        self.assertEqual([miss[k] for k in ("slot","epoch","status","count","alreadyPending")],
                         [19112,88,1,3,6])
        self.assertNotIn("mtMiss",status.cost_probe(struct.pack("<I",8)+bytes(94788)))
        for version,stride in ((1,368),(2,384)):
            evidence=bytearray(144+64*stride+128*64+64*56+64*32)
            struct.pack_into("<3I",evidence,0,version,1,1)
            head=bytearray(160)
            head[40:42]=bytes([4,73])
            head[76]=15
            head[116:120]=bytes([18,41,0,15])
            struct.pack_into("<4Q18I160s96s2I",evidence,144,1,2,3,0,1,1,1,1,2,1,7,3,0,0,
                             6,3,3,149,1381,2,160,0,head,bytes(96),40,2)
            if version==2:
                struct.pack_into("<4I",evidence,144+368,3,2,0x2a0,21)
            row,=status.evidence_probe(bytes(evidence))["afTx"]
            self.assertEqual(row.get("matches24"),True if version==2 else None)
            self.assertEqual(row.get("target"),3 if version==2 else None)

    def setUp(self):
        self.report = dict(uuid="TARGET", pci_uuid="PCI", inputs_sha256="a"*64, region={"channels_by_country": {"CN": [6, 161], "00": [6]}},
                           native_uuids={key: "NATIVE" for key in status.LIBRARIES})
        self.loaded = "TARGET " + status.IDENTIFIER + "\nPCI com.apple.iokit.IOPCIFamily\n"
        self.loaded += "\n".join("NATIVE " + v for v in status.LIBRARIES)
        self.front = dict(paired=1, enabled=1, state=6, ready=1, connects=1, session=3, channel=161,
                          authorized=1, protection=2, tx4=2, rx4=1, mask3=128)
        self.board = dict(boots=1, online=1, msi=1, ready=3, first=1, links=1, pair=1, group=1)
        self.infra = dict(IOObjectClass="WhateverAirInfra", IOInterfaceName="en7",
                          IO80211InterfaceRole="Infrastructure")
        self.bsd = {"IOObjectClass": "WhateverAirBSD", "BSD Name": "en7"}
        parent = dict(IOObjectClass="WhateverAirController", IORegistryEntryChildren=[self.infra, self.bsd])
        self.service = dict(IOObjectClass="WhateverAirMT7922", IOMatchCategory="IODefaultMatchCategory",
                            CFBundleIdentifier=status.IDENTIFIER, WAInput="a"*64, WAStage="station",
                            WACountry="CN", WAIndoor=1, WANativeStep="complete", WAPublishStep="submitted",
                            WANativeLayout=255, WANativeLinked=1, WANativePair=127, WANativeGateChecks=31,
                            WADeviceStep="running", WADeviceResult="ok", IORegistryEntryChildren=[parent])
        self.pci = {"vendor-id": b"\xc3\x14\0\0", "device-id": b"\x22\x79\0\0", "class-code": b"\0\x80\x02\0",
                    "IOObjectClass": "IOPCIDevice", "IORegistryEntryChildren": [self.service]}

    def devices(self):
        self.service.update(WAStation=blob(status.FRONT, **self.front), WABoard=blob(status.BOARD, **self.board),
                            WATraffic=blob(status.TRAFFIC))
        return [self.pci]

    def result(self):
        return status.evaluate(self.report, self.loaded, self.devices())

    def test_dynamic_power_build(self):
        self.assertNotIn("dynamicPowerDisabled",self.result())
        self.report["dynamic_power_disabled"]=False
        self.assertEqual(self.result()["dynamicPowerDisabled"],0)
        self.report["dynamic_power_disabled"]=True
        with self.assertRaises(ValueError):
            self.result()
        for bad in (True, 2, "1", None):
            self.service["WADynamicPowerDisabled"]=bad
            with self.assertRaises(ValueError):
                self.result()
        for flag in (0,1):
            self.service["WADynamicPowerDisabled"]=flag
            self.report["dynamic_power_disabled"]=not flag
            with self.assertRaises(ValueError):
                self.result()
            self.report["dynamic_power_disabled"]=bool(flag)
            result=self.result()
            self.assertEqual(result["dynamicPowerDisabled"],flag)
            self.assertIn("forced off" if flag else "follows system requests",status.summary(result))

    def test_runtime_edges(self):
        devices = self.devices()
        self.report.update(target=dict(status.MT7922), event_probe=True)
        self.service["WABoard"] = blob(status.SESSION, boots=1, online=1, links=1, first=1, pair=1, group=1)
        self.service["WAMT7922"] = blob(status.MTK_EVENTS, ready=3, msi=1, irqActive=1, irqRuns=4)
        read = lambda: status.evaluate(self.report, self.loaded, devices)
        self.assertEqual(read()["state"], "probe-missing")
        self.service["WAWakeProbe"] = blob(status.WAKE, generation=1)
        self.assertEqual(read()["state"], "updating")
        self.service["WAWakeProbe"] = blob(status.WAKE, runs=8, timers=3, timedRx=1)
        self.assertEqual(read()["state"], "probe-missing")
        self.service["WAQueueProbe"] = blob(status.QUEUE, generation=2)
        self.assertEqual(read()["state"], "updating")
        self.service["WAQueueProbe"] = blob(status.QUEUE, txWaitSamples=2, txWaitSlow=1)
        with self.assertRaises(ValueError):
            read()
        self.service["WAQueueProbe"] = blob(status.QUEUE, txWaitSamples=2, txWaitSlow=1,
                                              txWaitUnder1=1, txWaitMaxUs=901000)
        r = read()
        self.assertEqual(r["queueProbe"]["txWaitSlow"], 1)
        self.assertIn("normal TX queue", status.summary(r))
        self.assertEqual(r["hardware"]["irqEdges"], 0)
        self.assertEqual(r["wakeProbe"]["timedRx"], 1)
        self.assertIn("Runtime MSI enabled, no interrupts observed", status.summary(r))
        changed = dict(r, hardware=dict(r["hardware"], irqEdges=1))
        self.assertNotEqual(status.key(r), status.key(changed))
        self.assertEqual(status.key(changed), status.key(dict(r, hardware=dict(r["hardware"], irqEdges=2))))
        for item in ("wrongPeer", "irqProgress"):
            self.assertNotEqual(status.key(changed), status.key(dict(r, hardware=dict(changed["hardware"], **{item: 1}))))
        self.service["WAMT7922"] = blob(status.MTK_EVENTS, ready=3, msi=1, irqActive=1, irqEdges=7,
                                         irqRuns=6, irqStatus=4, irqNoEdge=2, wrongPeer=1)
        r = read()
        self.assertEqual(r["state"], "linked")
        self.assertIn("Runtime MSI interrupts 7.", status.summary(r))
        self.assertIn("peer mismatches 1", status.summary(r))
        self.service["WAWakeProbe"] = blob(status.WAKE, runs=2, timers=1, timedRx=2)
        with self.assertRaises(ValueError):
            read()

    def test_match_running_mode(self):
        self.report.update(mode="msi", target=dict(status.MT7922))
        devices = self.devices()
        self.service.update(WABoard=blob(status.SESSION, boots=1, online=1, links=1, first=1, pair=1, group=1),
                            WAMT7922=blob(status.MTK_EVENTS, ready=3, msi=1, irqActive=1, irqEdges=3))
        with self.assertRaises(ValueError):
            status.evaluate(self.report, self.loaded, devices)
        self.service["WASchedule"] = "poll"
        with self.assertRaises(ValueError):
            status.evaluate(self.report, self.loaded, devices)
        for mode in ("msi", "slices"):
            self.report["mode"] = mode
            self.service["WASchedule"] = mode
            self.assertEqual(status.evaluate(self.report, self.loaded, devices)["mode"], mode)
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.service.update(WAMT7922=blob(status.MTK_EVENTS, ready=3, msi=1, irqActive=0))
                status.evaluate(self.report, self.loaded, devices)
            self.service.update(WAMT7922=blob(status.MTK_EVENTS, ready=3, msi=1, irqActive=1))
        self.service["WASchedule"] = "msi"
        with self.assertRaises(ValueError):
            status.evaluate(self.report, self.loaded, devices)

    def test_ht_negotiation_and_evidence(self):
        self.report.update(mode="ht20", target=dict(status.MT7922))
        devices = self.devices()
        self.service.update(WASchedule="ht20",
                            WAMT7922=blob(status.MTK_EVENTS, ready=3, msi=1, irqActive=1))
        def read(**fields):
            self.service["WABoard"] = blob(status.SESSION_HT, boots=1, online=1, links=1,
                                           first=1, pair=1, group=1, **fields)
            return status.evaluate(self.report, self.loaded, devices)
        self.assertEqual(read()["state"], "linked")
        self.assertIn("legacy rates", status.summary(read(wmm=1)))
        self.assertEqual(read(wmm=1, htMcs=255, generation=2)["state"], "updating")
        for bad in (dict(wmm=2), dict(htMcs=255), dict(wmm=1, htMcs=256),
                    dict(txBa=1), dict(wmm=1, htMcs=127, rxBa=256)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                read(**bad)
        result = read(wmm=1, htMcs=255, txBa=33, rxBa=1, txQos=200, txEligible=151, rxQos=24,
                      rxWindow=21, rxDetails=20, rxAmpdu=18, rxHt20=23)
        summary = status.summary(result)
        for part in ("HT20", "0,5", "151", "18", "20"):
            self.assertIn(part, summary)
        self.assertIn("aggregation flag missing", status.summary(read(wmm=1, htMcs=255, rxQos=77)))
        for mode, invalid in (("ht20-single", "txBa"), ("ht20-tx", "rxBa")):
            self.report["mode"] = self.service["WASchedule"] = mode
            with self.assertRaises(ValueError):
                read(wmm=1, htMcs=255, **{invalid: 1})

    def test_he_negotiation_and_evidence(self):
        self.report.update(mode="he80", target=dict(status.MT7922))
        devices = self.devices()
        self.service.update(WASchedule="he80",
                            WAMT7922=blob(status.MTK_EVENTS, ready=3, msi=1, irqActive=1))
        def read(**fields):
            self.service["WABoard"] = blob(status.SESSION_HE, boots=1, online=1, links=1,
                                           first=1, pair=1, group=1, **fields)
            return status.evaluate(self.report, self.loaded, devices)
        result = read(wmm=1, htMcs=255, htMcs2=255, txBa=1, rxBa=1, phyMode=3, widthMHz=80,
                      centerChannel=155, streams=2, vhtRxMcs=0xfffa, vhtTxMcs=0xfffa,
                      heRxMcs=0xfffa, heTxMcs=0xfffa, bssColor=27, txQos=120, txEligible=119,
                      rxQos=40, rxWindow=38, rxDetails=38, rxAmpdu=36, rxHe=36, rxWide80=36,
                      rxTwoStream=36, txBudget=64)
        self.assertEqual(result["state"], "linked")
        self.assertEqual(result["board"]["bssColor"], 27)
        self.assertEqual(result["board"]["txBudget"], 64)
        text = status.summary(result)
        for part in ("HE80 (center 155, NSS 2)", "BSS Color 27", "confirmed RX frames by mode HE 36,", "TX in-flight limit 64"):
            self.assertIn(part, text)
        for bad in (dict(wmm=1, htMcs=255, phyMode=4), dict(wmm=1, htMcs=255, bssColor=64),
                    dict(wmm=1, htMcs=255, phyMode=3, rxHe=10, rxQos=5)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                read(**bad)

    def test_ba_probe_matches_association_and_hardware(self):
        self.report.update(mode="ht20", target=dict(status.MT7922), event_probe=True)
        devices = self.devices()
        self.service.update(WASchedule="ht20", WAWakeProbe=blob(status.WAKE),
                            WAQueueProbe=blob(status.QUEUE), WAScanProbe=blob(status.SCAN),
                            WAMT7922=blob(status.MTK_EVENTS, ready=3, msi=1, irqActive=1),
                            WABoard=blob(status.SESSION_HT, boots=1, online=1, links=1, first=1,
                                         pair=1, group=1, wmm=1, htMcs=255, txRequest=1))
        read = lambda: status.evaluate(self.report, self.loaded, devices)
        self.assertEqual(read()["state"], "linked")  # Earlier field-tested HT20 diagnostic build
        self.report.update(ba_probe=True)
        self.assertEqual(read()["state"], "probe-missing")
        self.service["WABaProbe"] = blob(status.BA, offered=255, beacon=1, association=1,
                                         txMask=1, txOk=1, singles=7, actions=1, rejected=1)
        self.assertEqual(read()["state"], "probe-missing")
        self.service["WAMT7922Ba"] = blob(status.MTK_BA, generation=1)
        self.assertEqual(read()["state"], "updating")
        self.service["WAMT7922Ba"] = blob(status.MTK_BA, actions=3, malformed=1, responses=2)
        r = read()
        self.assertEqual((r["baProbe"]["singles"], r["mtBaProbe"]["responses"]), (7, 2))
        self.assertIn("single frames during negotiation 7", status.summary(r))
        self.assertIn("Adapter observed", status.summary(r))
        self.service["WABaProbe"] = blob(status.BA, generation=1)
        self.assertEqual(read()["state"], "updating")
        for data in (b"\0"*4, blob(status.BA, txMask=256), blob(status.BA, beacon=99),
                     blob(status.BA, txOk=1, txFail=1), blob(status.BA, actions=1, requests=1, full=1)):
            self.service["WABaProbe"] = data
            with self.assertRaises(ValueError):
                read()
        self.service["WABaProbe"] = blob(status.BA)
        for data in (blob(status.MTK_BA, actions=1, malformed=2),
                     blob(status.MTK_BA, actions=1, requests=1, responses=1)):
            self.service["WAMT7922Ba"] = data
            with self.assertRaises(ValueError):
                read()

    def test_discovery_evidence_keeps_station_separate(self):
        self.report.update(mode="discovery",target=dict(status.MT7922),event_probe=True)
        devices=self.devices()
        self.service.update(WASchedule="discovery",WAWakeProbe=blob(status.WAKE),WAQueueProbe=blob(status.QUEUE),
                            WAScanProbe=blob(status.SCAN),WABoard=blob(status.SESSION_HE,boots=1,online=1,links=1,
                            first=1,pair=1,group=1),WAMT7922=blob(status.MTK_EVENTS,ready=3,msi=1,irqActive=1))
        def read(**fields):
            if fields:
                self.service["WADiscoveryProbe"]=blob(status.DISCOVERY,**fields)
            return status.evaluate(self.report,self.loaded,devices)
        self.assertEqual(read()["state"], "probe-missing")
        self.assertEqual(read(generation=1)["state"], "updating")
        self.assertEqual(read(creates=1,stage=7)["state"],"probe-missing")
        self.service["WAMT7922Direct"]=blob(status.MTK_DIRECT,generation=1)
        self.assertEqual(read()["state"],"updating")
        self.service["WAMT7922Direct"]=blob(status.MTK_DIRECT,candidates=1,unicast=2)
        with self.assertRaises(ValueError):
            read()
        old=struct.pack("<18I",1,0,220,220,200,20,214,0,0,220,0,153,161,0,56,0,0x20000,0)
        self.service["WAMT7922Direct"]=old
        previous=read(dataUp=1)
        self.assertEqual(previous["mtDirectProbe"]["lastError"],0x20000)
        self.assertNotIn("rawHintOk",previous["mtDirectProbe"])
        self.assertNotIn("translation hints",status.summary(previous))
        self.service["WAMT7922Direct"]=old+bytes(8)
        with self.assertRaises(ValueError):
            read()
        self.service["WAMT7922Direct"]=blob(status.MTK_DIRECT,noDs=7,candidates=6,unicast=5,group=1,
                                            malformed=2,cipherDrops=1,lastChannel=149,lastError=4,
                                            rawHintOk=3,rawHintRejected=1)
        with self.assertRaises(ValueError):
            read(rxCandidate=1,rxLocal=2)
        before=read(creates=1,stage=7)
        self.assertEqual(before["state"], "linked")
        self.assertNotIn("clockProbe",before)
        self.report["awdl_timing"]=True
        self.assertEqual(read()["state"],"probe-missing")
        def words(n,*head):
            return struct.pack("<%dI"%n,*head,*([0]*(n-len(head))))
        self.service.update(WAAwdlClock=words(8+16*25+32*15+64*25,1,0,20,1,1,1,0,0,0xfffffffe,1),
                            WAAwdlMonitor=words(8+10+9*27+1,1,0,12,1,1,1,0,0,7,1),
                            WAMT7922Air=words(12+32*11,1,2))
        self.assertEqual(read()["state"],"updating")
        self.service["WAMT7922Air"]=words(12+32*11,1,0)
        result=read()
        self.assertEqual(result["clockProbe"]["change"][0]["atUs"],0xfffffffe)
        self.assertEqual(result["clockProbe"]["stampUs"],0x100000014)
        self.assertEqual(result["monitorProbe"]["packets"][0],0x100000007)
        self.assertEqual(result["mtAirProbe"]["local"],0)
        for field in ("WAAwdlClock","WAAwdlMonitor","WAMT7922Air"):
            data=self.service[field]
            for bad in (data[:-4],data+bytes(4),b"\x02"+data[1:]):
                self.service[field]=bad
                with self.assertRaises(ValueError):
                    read()
            self.service[field]=data
        self.report["awdl_phase_b"]=True
        self.assertEqual(read()["state"],"probe-missing")
        self.service["WAMT7922Visit"]=words(69640,1,0)
        with self.assertRaises(ValueError):  # Legacy snapshots lack actual event handoff and rates
            read()
        self.service.update(WAAwdlClock=words(8+16*25+32*15+64*36,3,0),
                            WAAwdlMonitor=words(8+10+9*27+1+6+16*10,2,0))
        self.assertEqual(read()["mtVisit"]["txCount"],0)
        self.report["awdl_phase_c1"]=True
        with self.assertRaises(ValueError):
            read()
        self.service["WAAwdlMonitor"]=words(500,3,0)
        self.assertEqual(read()["monitorProbe"]["submitted"]["packets"],[0]*5)
        self.report["awdl_phase_c2"]=True
        for count,version in ((500,3),(3440,4),(3512,4)):
            self.service["WAAwdlMonitor"]=words(count,version,0)
            with self.assertRaises(ValueError):
                read()
        self.service["WAAwdlMonitor"]=words(3512,5,0)
        combined=read()["monitorProbe"]
        self.assertEqual((combined["afPosts"],combined["submitted"]["packets"]),(0,[0]*5))
        current=bytearray(words(3546,6,0))
        struct.pack_into("<4QII2B",current,1928,350,1,0,1,2,4,149,6)
        struct.pack_into("<4I",current,2000,0x23,1,0x10,8)
        self.service["WAAwdlMonitor"]=bytes(current)
        with self.assertRaises(ValueError):
            read()
        self.service["WAAwdlClock"]=words(8+16*25+32*15+64*38,4,0)
        schedule=read()["monitorProbe"]["schedule129"]
        self.assertEqual((schedule["options"],schedule["encoding"],schedule["flags"]),(0x23,1,[16,8]))
        current[2016]=1
        self.service["WAAwdlMonitor"]=bytes(current)
        with self.assertRaises(ValueError):
            read()
        self.service["WAAwdlClock"]=words(8+16*25+32*15+64*36,3,0)
        self.service["WAAwdlMonitor"]=words(3512,5,0)
        del self.report["awdl_phase_c1"]
        with self.assertRaises(ValueError):
            read()
        self.service["WAAwdlMonitor"]=words(3440,4,0)
        self.assertNotIn("eligible",read()["monitorProbe"])
        del self.report["awdl_phase_c2"]
        self.service["WAAwdlMonitor"]=words(428,2,0)
        self.service["WAMT7922Visit"]=words(69640,1,7)
        self.assertEqual(read()["state"],"updating")
        del self.report["awdl_phase_b"]
        del self.report["awdl_timing"]
        sample=read(creates=1,stage=8,role=6,bound=1,manager=1,linked=1,starts=1,psf=1,enabled=1,
                    seenHi=1 << (42-32),acceptedHi=1 << (42-32),lastCode=0xe00002c2)
        self.assertNotEqual(status.key(before),status.key(sample))
        self.assertEqual(sample["discovery"]["sent"],0)
        self.assertEqual(sample["discovery"]["lastCode"],0xe00002c2)
        self.assertIn("AWDL",status.summary(sample))
        self.assertIn("151",status.summary(sample))
        for field in ("rxPadded","zeroModes","psfResumed","advertisers","parentAccepted","unpaired",
                      "alignRejected","longGaps","syncedStarts","cachePosted","demand","umiAck","dataSent",
                      "dataRx","inputHeld","inputPosted","txStalled","txReturned","peerRefused"):
            edge=read(creates=1,stage=7,**{field:1})
            self.assertNotEqual(status.key(before),status.key(edge))
            self.assertIn(field,status.Intervals.fields["discovery"].split())
        padded=read(rxPadded=8,zeroModes=1,psfResumed=2)
        self.assertIn("Frames with padding removed 8,",status.summary(padded))
        self.assertIn("mode 0 received 1,",status.summary(padded))
        self.assertIn("new sync template reused after switch 2.",status.summary(padded))
        delayed=read(creates=1,stage=8,role=6,bound=1,advertisers=3,parentAccepted=2,unpaired=1,
                     alignRejected=1,sampleAgeUs=132,pairUs=370,longGaps=2,startGapUs=1888444,syncedStarts=14)
        msg=status.summary(delayed)
        for phrase in ("Names filled at creation 0","BSD 1","229 accepted 3","matches 2","unpaired external addresses 1","Clock sync rejected 1",
                       "132","370","1888444","Synchronized windows 14"):
            self.assertIn(phrase,msg)
        data=read(dataUp=1,cacheAdds=4,cachePosted=3,dataSent=15,dataAck=12,dataMiss=1,
                  txHtFrames=25,txVhtFrames=17,txNoPhy=3,rxHtFrames=41,rxVhtFrames=2,rxNoPhy=6,
                  dataRx=18,inputHeld=3,inputPosted=11,peerRefused=1,contextStatus=0x88550003,
                  cacheAbandoned=1,cacheLastUs=4000,cacheMaxUs=7200,txHome=12,txHigh=3,txLastChannel=149,
                  rxCandidate=21,rxLocal=19,rxGroup=2,rxRadio=2,rxDecap=1,rxHomePassive=5,rxLastChannel=161,
                  rxRetained=7,rxWrongChannel=1,rxTransition=1,awayRequests=4,awayStarted=3,awayMissed=1,
                  rxAway=5,awayHome=3,awayMaxUs=51380,awayLastChannel=149,
                  awayTx=1,awayPeer=2,awayAnnounce=1,soloReady=7,soloReused=3,continuedWindows=15,
                  interleavedScans=9,scanWindows=8,txRequests=21,txReported=13)
        for phrase in ("Outside standalone windows 7","off-channel RX 5","channel mismatch 1","confirmed returns 3","51380","pulls 21","completed 13",
                       "pending TX 1","peer contact 2","announcements 1","reused 3","consecutive windows on the same channel 15","Standalone scan slices 9","inter-slice windows 8"):
            self.assertIn(phrase,status.summary(data))
        for text in ("Cache adds 4","51 posts 3","unicast submitted 15","confirmed 12","failed 1","direct RX 18","Held by system 3","delivered 11","0x88550003"):
            self.assertIn(text,status.summary(data))
        for text in ("already withdrawn by the system 1","4000","7200","outside a home window 5","radio constraints 2","decapsulation failed 1",
                     "TX announcements with HT 25, VHT 17, neither 3","RX announcements with HT 41, VHT 2, neither 6",
                     "hardware candidates 6","descriptor rejected 2","key ownership rejected 1","Raw frames with translation hints accepted 3, rejected 1"):
            self.assertIn(text,status.summary(data))
        watch=status.Intervals()
        data["state"]="disconnected"
        self.assertIsNone(watch.sample(data,10))
        data["discovery"]["txVhtFrames"]+=5
        data["discovery"]["rxNoPhy"]+=2
        data["discovery"]["rxRetained"]+=4
        data["discovery"]["awayHome"]+=2
        data["discovery"]["txRequests"]+=6
        data["discovery"]["scanWindows"]+=7
        data["board"]["generation"]+=1
        data["discovery"]["inputPosted"]+=3
        data["mtDirectProbe"]["candidates"]+=1
        data["mtDirectProbe"]["rawHintOk"]+=1
        data["discovery"]["cacheLastUs"]=3000
        delta=watch.sample(data,1010)
        self.assertEqual(delta["discovery"]["inputPosted"],3)
        self.assertEqual(delta["discovery"]["txVhtFrames"],5)
        self.assertEqual(delta["discovery"]["rxNoPhy"],2)
        self.assertEqual(delta["discovery"]["rxRetained"],4)
        self.assertEqual(delta["discovery"]["awayHome"],2)
        self.assertEqual(delta["discovery"]["txRequests"],6)
        self.assertEqual(delta["discovery"]["scanWindows"],7)
        self.assertEqual(delta["levels"]["awayMaxUs"],51380)
        self.assertNotIn("awayLastChannel",delta["discovery"])
        self.assertEqual(delta["levels"]["dataUp"],1)
        self.assertEqual(delta["levels"]["cacheLastUs"],3000)
        self.assertEqual(delta["mtDirectProbe"]["candidates"],1)
        self.assertEqual(delta["mtDirectProbe"]["rawHintOk"],1)
        self.assertNotIn("cacheLastUs",delta["discovery"])
        self.assertNotIn("traffic",delta)
        data["state"]="linked"
        data["board"]["generation"]+=1
        self.assertIsNone(watch.sample(data,2010))
        data["board"]["generation"]+=1
        data["mtDirectProbe"]["malformed"]+=1
        data["mtDirectProbe"]["rawHintRejected"]+=1
        delta=watch.sample(data,3010)
        self.assertEqual(delta["mtDirectProbe"]["malformed"],1)
        self.assertEqual(delta["mtDirectProbe"]["rawHintRejected"],1)
        self.assertEqual(delta["levels"]["rxLastChannel"],161)
        with self.assertRaises(ValueError):
            read(rxRadio=1,rxTransition=2)
        with self.assertRaises(ValueError):
            read(awayLastChannel=256)
        with self.assertRaises(ValueError):
            read(awayRequests=3,awayAnnounce=3,awayPeer=1)
        self.service["WADiscoveryProbe"]=blob(status.DISCOVERY_V7,enabled=1,dataUp=1,awayRequests=9)
        v7=read()
        self.assertEqual(v7["discovery"]["version"],7)
        self.assertNotIn("awayPeer",v7["discovery"])
        self.assertIn("Connected off-channel requests 9",status.summary(v7))
        self.assertNotIn("inter-slice windows",status.summary(v7))
        self.service["WADiscoveryProbe"]=blob(status.DISCOVERY_V6,enabled=1,dataUp=1,rxHtFrames=4)
        self.assertEqual(read()["discovery"]["version"],6)
        self.assertNotIn("rxRetained",read()["discovery"])
        self.service["WADiscoveryProbe"]=blob(status.DISCOVERY_V5,enabled=1,dataUp=1)
        self.assertEqual(read()["discovery"]["version"],5)
        self.assertNotIn("txHtFrames",read()["discovery"])
        self.service["WADiscoveryProbe"]=blob(status.DISCOVERY_V4,enabled=1,dataUp=1)
        self.report["awdl_data"]=True
        self.assertEqual(read()["discovery"]["version"],4)
        self.assertNotIn("mtDirectProbe",read())
        self.report.pop("awdl_data")
        self.service["WADiscoveryProbe"]=blob(status.DISCOVERY_V3,enabled=1,syncedStarts=2)
        self.assertNotIn("dataUp",read()["discovery"])
        self.assertIn("Synchronized windows 2",status.summary(read()))
        self.report["awdl_data"]=True
        with self.assertRaises(ValueError):
            read()
        self.report.pop("awdl_data")
        self.service["WADiscoveryProbe"]=blob(status.DISCOVERY_V2,enabled=1,rxPadded=3)
        self.assertNotIn("parentAccepted",read()["discovery"])
        self.assertIn("Frames with padding removed 3,",status.summary(read()))
        self.assertNotIn("229 accepted",status.summary(read()))
        self.service["WADiscoveryProbe"]=blob(status.DISCOVERY_V1,enabled=1)
        self.assertNotIn("rxPadded",read()["discovery"])
        self.assertNotIn("Frames with padding removed",status.summary(read()))
        rejected=read(identityOnReplies=1,identityOnStatus=0x8000f38a,identityFailed=1,bitmap=0x30010001,
                      offset=10000,slots=16,step=4,lastWindow=65535,lastChannel=149)
        self.assertIn("0x8000f38a",status.summary(rejected))
        self.assertIn("0x30010001",status.summary(rejected))
        self.assertNotEqual(status.key(before),status.key(rejected))
        self.assertNotIn("0x8000f38a",status.summary(read(identityOnStatus=0x8000f38a)))
        self.assertEqual(read(psfSize=513,onceSize=1201,autoSize=2304)["discovery"]["autoSize"],2304)
        for wrong in (dict(lastWindow=65536),dict(enabled=2),dict(stage=99),dict(psfSize=2305),dict(onceSize=2305),dict(step=256)):
            with self.assertRaises(ValueError):
                read(**wrong)

    def test_tahoe_policy_probe(self):
        self.report.update(mode="slices",target=dict(status.MT7922),event_probe=True,wcl_probe=True)
        devices=self.devices()
        self.service.update(WASchedule="slices", WAWakeProbe=blob(status.WAKE), WAQueueProbe=blob(status.QUEUE),
                            WAScanProbe=blob(status.SCAN),
                            WABoard=blob(status.SESSION, boots=1, online=1, links=1, first=1, pair=1, group=1),
                            WAMT7922=blob(status.MTK_EVENTS, ready=3, msi=1, irqActive=1))
        def read(**fields):
            if fields:
                self.service["WAWclProbe"]=blob(status.WCL,**fields)
            return status.evaluate(self.report,self.loaded,devices)
        self.assertEqual(read()["state"],"probe-missing")
        self.assertEqual(read(generation=3)["state"],"updating")
        self.assertEqual(read(btVersions=14,btIndices=1023,limit11=4,txDisabled=1)["wclProbe"]["limit11"],4)
        self.assertEqual(read(settingValid=1,rtsApplied=2347,hotCount=7,roamAny=3)["wclProbe"]["roamAny"],3)
        r=read(linkRefused=1,rtsRefused=1,rtsReplies=1,rtsStatus=0x81020400,powerReplies=3,
               rtsRequested=2347,rtsReplyTarget=32,rtsApplied=2347,powerRequested=1,powerReplyTarget=1,
               powerApplied=1,settingValid=1,longRequested=6,longAttempts=12,realtimeActive=1)
        msg=status.summary(r)
        self.assertIn("0x81020400",msg)
        self.assertIn("RTS 32",msg)
        self.assertIn("long-frame attempts 6",msg)
        self.assertIn("combined long-frame attempts 12",msg)
        self.assertIn("0x00000000",msg)
        self.assertNotIn("Withdrew RTS and dynamic power saving",msg)
        self.assertIn("Warning",status.summary(dict(r,dynamicPowerDisabled=1)))
        self.assertNotIn("Warning",status.summary(dict(r,dynamicPowerDisabled=0)))
        self.service["WADynamicPowerDisabled"]=1
        self.report["dynamic_power_disabled"]=True
        off=read(powerRequested=1,settingValid=1,rtsApplied=2347)
        self.assertIn("forced off at build time",status.summary(off))
        self.assertNotIn("Warning",status.summary(off))
        self.assertEqual(off["wclProbe"]["powerRequested"],1)
        self.assertFalse(off["wclProbe"]["powerApplied"] or off["wclProbe"]["powerRefused"])
        del self.service["WADynamicPowerDisabled"],self.report["dynamic_power_disabled"]
        r=read(linkRefused=1,powerRefused=1,powerReplies=1,powerStatus=0xffffffff)
        self.assertIn("0xffffffff",status.summary(r))
        self.assertNotIn("0x00000000",status.summary(r))
        self.assertIn("No reply",status.summary(r))
        for fields in (dict(btVersions=1),dict(btIndices=1024),dict(btClasses=32),dict(txDisabled=2),dict(window=64),
                       dict(rtsRefused=1),dict(linkRefused=1),dict(linkRefused=1,powerRefused=2),
                       dict(powerReplyTarget=1),dict(rtsReplyTarget=32),dict(rtsReplies=1,rtsReplyTarget=2348),
                       dict(powerReplies=1,powerReplyTarget=2),dict(longRequested=256),
                       dict(rtsStatus=0x80000000),dict(powerStatus=1,powerReplies=2),
                       dict(rtsRefused=1,linkRefused=1,rtsReplies=1,rtsStatus=0),
                       dict(hotCount=8),dict(roamLocked=2),dict(rtsApplied=2348,settingValid=1),dict(realtimeActive=2),
                       dict(powerApplied=1),dict(powerRequested=2),dict(rtsRequested=2348),dict(longAttempts=256)):
            with self.assertRaises(ValueError):
                read(**fields)
        self.service["WAWclProbe"]=blob(status.WCL_V1,ht=4)
        self.assertEqual(read()["wclProbe"]["ht"],4)
        self.assertNotIn("roamAny",read()["wclProbe"])
        self.service["WAWclProbe"]=blob(status.WCL_V2,roamAny=1)
        self.assertEqual(read()["wclProbe"]["roamAny"],1)
        self.assertNotIn("txVoice",read()["wclProbe"])
        self.service["WAWclProbe"]=blob(status.WCL_V3,linkRefused=1,qosTight=3)
        old=read()
        self.assertEqual(old["wclProbe"]["qosTight"],3)
        self.assertNotIn("rtsStatus",old["wclProbe"])
        self.assertIn("Withdrew RTS and dynamic power saving",status.summary(old))
        self.service["WAWclProbe"]=blob(status.WCL)[:4*len(status.WCL_V3)]
        with self.assertRaises(ValueError):
            read()
        self.service["WAWclProbe"]=blob(status.WCL)[:4*len(status.WCL_V1)]
        with self.assertRaises(ValueError):
            read()
        del self.service["WAWclProbe"]
        del self.report["wcl_probe"]
        self.assertNotIn("wclProbe",read())  # Legacy diagnostics remain readable

    def test_slice_events(self):
        self.report.update(mode="slices", target=dict(status.MT7922), event_probe=True)
        devices = self.devices()
        self.service.update(WASchedule="slices", WAWakeProbe=blob(status.WAKE), WAQueueProbe=blob(status.QUEUE),
                            WABoard=blob(status.SESSION, boots=1, online=1, links=1, first=1, pair=1, group=1),
                            WAMT7922=blob(status.MTK_EVENTS, ready=3, msi=1, irqActive=1))
        read = lambda: status.evaluate(self.report, self.loaded, devices)
        self.assertEqual(read()["state"], "probe-missing")
        self.service["WAScanProbe"] = blob(status.SCAN, generation=9)
        self.assertEqual(read()["state"], "updating")
        counters = dict(started=7, completed=3, expired=1, cancelled=1, failed=1, returned=6,
                        wakeSent=6, wakeOk=4, wakeFailed=1, intervals=3, txIntervals=2,
                        homeTx=5, homeRx=4, minHomeUs=30133,
                        awaySamples=6, awayMaxUs=154000, awayUnder512=5, awayUnder128=1,
                        wakeSamples=5, wakeMaxUs=1320, wakeUnder8=5,
                        beacons=11, probeResponses=4)
        def sample(**overrides):
            self.service["WAScanProbe"] = blob(status.SCAN, **dict(counters, **overrides))
            return read()
        result = sample()
        self.assertEqual(result["scanProbe"], dict(dict.fromkeys(status.SCAN, 0), version=2, **counters))
        self.assertIn("Inter-slice", status.summary(result))
        self.assertIn("probe responses 4.", status.summary(result))
        self.assertNotEqual(status.key(result), status.key(sample(wakeFailed=2)))
        # Legacy v1 scan probe snapshots remain readable.
        v1 = {k: v for k, v in counters.items() if k in status.SCAN_V1}
        self.service["WAScanProbe"] = blob(status.SCAN_V1, **v1)
        self.assertEqual(read()["scanProbe"], dict(dict.fromkeys(status.SCAN_V1, 0), version=1, **v1))
        for wrong in (dict(awayUnder128=0), dict(wakeSamples=6), dict(completed=5),
                      dict(started=5), dict(returned=7), dict(wakeSent=7), dict(wakeOk=6),
                      dict(txIntervals=4), dict(homeTx=1), dict(intervals=5)):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                sample(**wrong)
        self.service["WAScanProbe"] = b""
        with self.assertRaises(ValueError):
            read()

    def test_radio_clock(self):
        # The monotonic clock in Python on 25G332 may use a process-specific origin. Do not derive absolute bucket IDs from it.
        class Clock:
            CLOCK_UPTIME_RAW = 8
            def __init__(self, values):
                self.values = iter(values)
            def clock_gettime_ns(self, mode):
                assert mode == 8
                return next(self.values)
            def time_ns(self):
                return 7654321123456
            def monotonic_ns(self):
                raise AssertionError("process clock used incorrectly")
        c = Clock([604005001201, 604005003681])
        self.assertEqual(status.radio_clock(c), dict(wallUs=7654321123, beforeUs=604005001, afterUs=604005004))
        self.assertIsNone(status.radio_clock(Clock([9000, 4000])))
        self.assertIsNone(status.radio_clock(object()))

    def test_radio_probe(self):
        self.report.update(mode="slices", target=dict(status.MT7922), event_probe=True, radio_probe=True)
        devices = self.devices()
        self.service.update(WASchedule="slices", WAWakeProbe=blob(status.WAKE), WAQueueProbe=blob(status.QUEUE),
                            WAScanProbe=blob(status.SCAN, started=2, completed=1, expired=1, returned=2),
                            WABoard=blob(status.SESSION, boots=1, online=1, links=1, first=1, pair=1, group=1),
                            WAMT7922=blob(status.MTK_EVENTS, ready=3, msi=1, irqActive=1))
        read = lambda: status.evaluate(self.report, self.loaded, devices)
        self.assertEqual(read()["state"], "probe-missing")
        # Construct bytes independently of the field table used by the decoder.
        def raw(generation=0, flags=383, event=435000, accepted=4, old=1, mask=383):
            header = struct.pack("<6I", 1, generation, 81, 1, 161, 100)
            def segment(bits):
                detail = [476, 4, 7, 1, 1, 1, 513, 1027] if bits & 2 else [0]*8
                return struct.pack("<28I", 1, 1, 161, 1, 2, 0, 0, 7, 3333, 74, bits,
                                   20, 53, 401000 if bits & 384 else 0, event if bits & 2 else 0,
                                   446000 if bits & 4 else 0, 448000 if bits & 8 else 0,
                                   448160 if bits & 16 else 0, 449123 if bits & 32 else 0, 2200, *detail)
            fields = [11, 6, 5, 1, 1, 1, 0, 0, 1, 1, 0, 4, 4, accepted, 4, 0, 0, 0, 1, 0,
                      2, 1, 1, 0, 1, 1, 1, 59]
            part = struct.pack("<5I28H", 80, 1011000, 1010990, 448000, 1123, *fields)
            stale = struct.pack("<5I28H", old, 0, 0, 0, 0, *([0]*28))
            return header + segment(flags) + segment(mask) + bytes(112) + part + stale + bytes(76*38)
        def sample(data):
            self.service["WAMT7922Radio"] = data
            return read()
        self.assertEqual(sample(raw(generation=1))["state"], "updating")
        r = sample(raw())
        a = r["radioProbe"]
        self.assertEqual(a["expired"]["eventUs"], 435000)
        self.assertEqual(a["first"]["ackUs"], 449123)
        self.assertEqual(a["first"]["fwScan"], 1027)
        self.assertEqual([v["tick"] for v in a["bins"]], [80])
        self.assertEqual(a["bins"][0]["timSet"], 1)
        self.assertEqual(a["bins"][0]["awayMaxUs"], 448000)
        self.assertEqual(a["bins"][0]["wakeMaxUs"], 1123)
        self.assertEqual(a["bins"][0]["hostGapUs"], 1011000)
        self.assertEqual(a["bins"][0]["bigAccepted"], 4)
        self.assertIn("scan complete event", status.summary(r))
        for bad in (raw()[:-1], raw()+bytes(1), raw(flags=127+128+256), raw(event=450000),
                    raw(accepted=5), raw(mask=127), raw(old=82)):
            with self.assertRaises(ValueError):
                sample(bad)
        # A poll may find no new publication, duplicates or a whole ring overwritten. Exclude double-counted partial intervals and fabricated zeros.
        intervals = status.Intervals()
        def step(tick, generation, link=1):
            view = dict(a, tick=tick, link=link, clock={"wallUs": 1234567}, bins=[dict(a["bins"][0], tick=t)
                                                     for t in range(max(80, tick-39), tick+1)])
            rec = dict(r, state="linked", radioProbe=view, board=dict(r["board"], generation=generation))
            return intervals.sample(rec, tick*100)
        self.assertIsNone(step(81, 4))
        batch = step(83, 5)["radio"]
        self.assertEqual([b["tick"] for b in batch["bins"]], [81, 82])
        self.assertEqual(batch["clock"], {"wallUs": 1234567})
        self.assertIsNone(step(83, 5))
        self.assertEqual(step(84, 6)["radio"]["bins"][0]["tick"], 83)
        self.assertEqual(step(127, 7)["radio"]["unobserved"], 4)
        self.assertIsNone(step(128, 8, link=2))
        # Keep return unconfirmed until the firmware event arrives. Legacy builds without this property remain readable.
        timed = raw(flags=257, mask=257)
        self.assertEqual(sample(timed)["radioProbe"]["expired"]["flags"], 257)
        del self.service["WAMT7922Radio"], self.report["radio_probe"]
        self.assertNotIn("radioProbe", read())

    def test_radio_queue_evidence(self):
        # Model the RX4 descriptor count at cancellation and the target event rank independently of the driver and firmware.
        def payload(ready=2, rank=2, lane=4, before=370000, checked=401025,
                    reason=3, flags=31, at=90100, stamped=1, version=2, pm=0, queue=120,
                    paired=1, results=1):
            header = struct.pack("<6I", version, 11, 81, 1, 161, 100)
            scan = struct.pack("<43I", 1, 1, 161, 1, 2, 0, 0, 7, 3333, 74, 383,
                               20, 53, 401000, 423000 if rank else 395000, 434000, 436000, 436160, 437123, 33000,
                               476, 4, 7, 1, 1, 1, 513, 1027,
                               before, 1, checked, 0, 1, ready, lane, rank, 1, 2, reason, 1, 3, pm, paired)
            values = [11, 6, 5, 1, 1, 1, 0, 0, 1, 1, 0, 4, 4, 4, 4, 0, 0, 0, 1, 0,
                      2, 1, 1, 0, 1, 1, 1, 59]
            frame = struct.pack("<5I28H4I8H2I4H", 80, 4400, 4300, 436000, 1123, *values,
                                7022, 1011000, 1009801, at, 0, 15, 7, 2, 1, 0, flags, stamped, queue, 23456, results, 3, 0, paired)
            return header + scan*2 + bytes(172) + frame + bytes(124*39)
        def parse(**overrides):
            return status.radio_snapshot(payload(**overrides))
        result = parse()
        self.assertIs(result["expired"]["inReadyPrefix"], True)
        self.assertIs(parse(ready=1)["expired"]["inReadyPrefix"], False)
        self.assertIsNone(parse(rank=0, lane=0)["expired"]["inReadyPrefix"])
        self.assertEqual(result["expired"]["drainWaits"], 1)
        self.assertEqual(result["expired"]["pmCount"], 3)
        b, = result["bins"]
        self.assertEqual((b["bigGapUs"], b["bigMacGap"], b["bigFlags"]), (1011000, 1009801, 31))
        self.assertEqual((b["rx0"], b["rx2"], b["rx4"], b["edgePolls"]), (0, 15, 7, 2))
        self.assertEqual(b["wakeReceiptUs"], 1003)
        text = status.summary(dict(self.result(), radioProbe=result))
        self.assertIn("At cancellation", text)
        self.assertEqual(text.count("queued at sample time"), 1)
        self.assertIn("First slice", text)
        self.assertIn("Latest timeout", text)
        self.assertIn("beyond consecutive entries ready at sample time", status.summary(dict(self.result(), radioProbe=parse(ready=1))))
        for bad in (dict(ready=65), dict(lane=3), dict(before=403000), dict(checked=400900),
                    dict(reason=0), dict(flags=30), dict(at=100000), dict(stamped=5), dict(version=1),
                    dict(pm=1), dict(queue=2000), dict(paired=2), dict(results=0)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse(**bad)

        # Append v3 slices and interval data independently to the v2 layout. Read both versions together.
        def third(wait=151000, left=150000, at=3590, pn=5, seq=4, flags=11, cursor=0):
            original = payload(version=3)
            head = original[:24]
            row = bytearray(original[24:196])
            struct.pack_into("<I", row, 24, cursor)
            struct.pack_into("<I", row, 32, 201020)
            segment = row + struct.pack("<2I", wait, left)
            bucket = original[540:664] + struct.pack("<2I2H", at, pn, seq, flags)
            return status.radio_snapshot(head + segment*2 + bytes(180) + bucket + bytes(136*39))
        v3 = third()
        self.assertEqual((v3["first"]["waitUs"], v3["first"]["initialHomeUs"]), (151000, 150000))
        bucket, = v3["bins"]
        self.assertEqual([bucket[k] for k in ("gapAtUs", "pnStep", "seqStep", "gapFlags")], [3590, 5, 4, 11])
        self.assertFalse(third(flags=2, pn=0, seq=0)["bins"][0]["gapFlags"] & 1)
        self.assertEqual(third(seq=0)["bins"][0]["seqStep"], 0)
        self.assertNotIn("waitUs", result["first"])
        self.assertNotIn("pnStep", b)
        text = status.summary(dict(self.result(), radioProbe=v3))
        self.assertIn("\nFirst slice of this connection", text)
        self.assertIn("151000", text)
        self.assertIn("150000", text)
        for bad in (dict(wait=140000), dict(cursor=1), dict(at=100000), dict(pn=0), dict(seq=4096),
                    dict(flags=32), dict(flags=2, pn=0), dict(flags=2, seq=0)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                third(**bad)

        # v4 distinguishes adjacent candidates from gaps spanning retries. Exclude time outside the return from ARB.
        def fourth(hold=8, peak=15, flags=8, retries=3, span=10600, pn=5, seq=4):
            original = payload(version=4)
            segment = original[24:196] + struct.pack("<3I", 0, 0, hold)
            bucket = original[540:664] + struct.pack("<2I2H3I2H", 3590, 0, 0, flags, peak, span, pn, seq, retries)
            return status.radio_snapshot(original[:24] + segment*2 + bytes(184) + bucket + bytes(152*39))

        v4 = fourth()
        self.assertEqual(v4["first"]["holdUs"], 8)
        self.assertIn("timing register write took 8 us", status.summary(dict(self.result(), radioProbe=v4)))
        self.assertNotIn("timing register write took", text)
        bucket, = v4["bins"]
        self.assertEqual([bucket[k] for k in ("holdMaxUs", "retrySpanUs", "resumePnStep",
                                             "resumeSeqStep", "sameRetries")], [15, 10600, 5, 4, 3])
        self.assertNotIn("holdUs", v3["recent"])
        self.assertNotIn("sameRetries", v3["bins"][0])
        self.assertEqual(fourth(pn=0, seq=0)["bins"][0]["sameRetries"], 3)
        self.assertEqual(fourth(span=0, seq=0)["bins"][0]["resumePnStep"], 5)
        for bad in (dict(hold=2001), dict(peak=436001), dict(flags=2), dict(retries=0),
                    dict(seq=4096), dict(pn=0), dict(retries=0, pn=0, seq=0)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                fourth(**bad)

        # Build a v5 sample independently. The longest gap spans a filtered retry during tuning and new delivery during another slice drain.
        def fifth(path=410, switch=1450, phase=5, origin=4, trail=24, left=5, right=1,
                  vector=0xa14d, ring=2, signal=-58, raw=1536, accepted=4, repeats=0,
                  peak=1900, flags=8, pn=5, seq=4):
            original = payload(version=5)
            segment = original[24:196] + struct.pack("<5I", 0, 0, 83, path, switch)
            bucket = original[540:664] + struct.pack("<2I2H3I2H", 3590, 0, 0, flags, 86, 10600, pn, seq, 3)
            bucket += struct.pack("<3Hb3B", 1473, raw, vector, signal, ring, phase, left)
            bucket += struct.pack("<3Hb3B", 1473, 1536, 0, 0, 0, 3, right)
            bucket += struct.pack("<4H2I", accepted, repeats, origin, trail, 500, peak)
            return status.radio_snapshot(original[:24] + segment*2 + bytes(192) + bucket + bytes(188*39))

        v5 = fifth()
        b, = v5["bins"]
        self.assertEqual((b["leftPhase"], b["rightPhase"], b["leftSignal"], b["rightVector"]), (5, 3, -58, 0))
        self.assertEqual((b["leftVector"], b["leftRing"], b["retryOrigin"], b["retryTrail"]), (0xa14d, 2, 4, 24))
        self.assertEqual((b["pathMaxUs"], b["switchMaxUs"]), (500, 1900))
        self.assertNotIn("leftPhase", bucket)
        self.assertIn("RX path setup 410 us, channel switch 1450 us", status.summary(dict(self.result(), radioProbe=v5)))
        # A retry at recovery belongs to the final frame bucket. A previous phase cannot serve as current retry evidence.
        last = dict(b, gapFlags=10, rightResult=5, filtered=1, repeatPhases=4,
                    resumePnStep=0, resumeSeqStep=0)
        status.radio_edges(last)
        for changes in (dict(repeatPhases=2), dict(gapFlags=8), dict(hostGapUs=0),
                        dict(sameRetries=0), dict(homes=0), dict(rightPhase=0, sameRetries=0)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                status.radio_edges(dict(last, **changes))
        for bad in (dict(path=468), dict(phase=9), dict(phase=0), dict(origin=0), dict(trail=8),
                    dict(left=1), dict(right=2), dict(vector=1), dict(vector=0x8080), dict(ring=1),
                    dict(signal=1), dict(signal=-128), dict(raw=1472), dict(raw=4097), dict(accepted=256),
                    dict(accepted=8), dict(repeats=4), dict(peak=436001)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                fifth(**bad)

    def test_initial_claim_survives_failure_and_reboot(self):
        devices = self.devices()
        self.report.update(target=dict(status.MT7922))
        self.service.update(WANativeStep="station-boot", WADeviceStep="admission",
                            WADeviceResult="cold-baseline", WAFaultStep="admission",
                            WAFaultResult="cold-baseline", WABoard=blob(status.SESSION,boots=1,failures=1),
                            WAMT7922=blob(status.MTK_EVENTS,error=20,ready=0xffffffff))
        self.service.pop("WAPublishStep")
        read = lambda: status.evaluate(self.report,self.loaded,devices)
        self.assertEqual(read()["state"],"startup-failed")
        self.assertNotIn("firstBoot",read())
        self.assertNotIn("None",status.summary(read()))
        fields = ("version owner fwState chip revision initialMaster dmaFlags attempts polls resetState before ready "
                  "sampleUs hostUs fwUs identityUs giveUs takeUs resetUs resetDoneUs checkedUs masterUs dmaUs "
                  "romUs readyUs").split()
        raw = dict(owner=2,fwState=3,chip=0x7922,revision=16,attempts=1,polls=1,resetState=3,
                   giveUs=2300,takeUs=5600,resetUs=5900,resetDoneUs=106000)
        raw.update({v:0xffffffff for v in ("checkedUs","masterUs","dmaUs","romUs","readyUs","before","ready")})
        self.service.update(WADeviceStep="reset",WADeviceResult="reset-rom",WAFaultResult="reset-rom",
                            WAFaultStep="reset",WAMT7922Boot=blob(fields,**raw))
        current = read()
        self.assertEqual(current["firstBoot"]["fwState"],3)
        self.assertEqual(current["firstBoot"]["sampleUs"],0)
        summary=status.summary(current)
        for word in ("host","Before initial attach","after reset 3","5600","DMA enablement not yet confirmed"):
            self.assertIn(word,summary)
        self.assertNotIn("4294967295",summary)
        self.service.update(WABoard=blob(status.SESSION,boots=1,isolated=1))
        self.assertEqual(read()["firstBoot"],current["firstBoot"])
        for bad in (dict(owner=3),dict(fwState=8),dict(ready=9),dict(resetUs=2300)):
            self.service["WAMT7922Boot"]=blob(fields,**dict(raw,**bad))
            with self.assertRaises(ValueError):
                read()

    def test_split_telemetry(self):
        devices = self.devices()
        self.report.update(target=dict(status.MT7922))
        self.service["WABoard"] = blob(status.SESSION, boots=1, online=1, links=1, first=1, pair=1, group=1)
        self.assertEqual(status.evaluate(self.report, self.loaded, devices)["state"], "updating")
        self.service["WAMT7922"] = blob(status.MTK, ready=3, msi=1, generation=1)
        self.assertEqual(status.evaluate(self.report, self.loaded, devices)["state"], "updating")
        self.service["WAMT7922"] = blob(status.MTK, ready=1, msi=1)
        self.assertEqual(status.evaluate(self.report, self.loaded, devices)["state"], "recovering")
        self.service["WAMT7922"] = blob(status.MTK, ready=3, msi=1, issued=4)
        r = status.evaluate(self.report, self.loaded, devices)
        self.assertEqual(r["state"], "linked")
        self.assertNotIn("msi", r["board"])
        self.assertNotIn("links", r["hardware"])
        self.assertEqual(r["hardware"]["issued"], 4)
        self.service["WAMT7922"] = blob(status.MTK, ready=7, msi=1)
        self.assertEqual(status.evaluate(self.report, self.loaded, devices)["state"], "linked")
        self.service["WABoard"] = blob(status.BOARD, **self.board)
        with self.assertRaises(ValueError):
            status.evaluate(self.report, self.loaded, devices)

    def test_independent_target(self):
        devices = self.devices()
        ident = "org.example.radio.reference"
        self.report["target"] = dict(vendor=0x1234, device=0x5678, service="WhateverAirTestRadio",
                                     bundle=ident, diagnostics="common")
        self.service.update(IOObjectClass="WhateverAirTestRadio", CFBundleIdentifier=ident,
                            WABoard=blob(status.SESSION, boots=1, online=1, links=1, first=1, pair=1, group=1))
        self.loaded = self.loaded.replace(status.IDENTIFIER, ident)
        with self.assertRaises(ValueError):
            status.evaluate(self.report, self.loaded, devices)
        self.pci["vendor-id"] = struct.pack("<I", 0x1234)
        self.pci["device-id"] = struct.pack("<I", 0x5678)
        raw = plistlib.dumps(devices)
        with patch.object(status, "capture", side_effect=[raw, b"192.0.2.3", b"yiaddr = 192.0.2.3", raw]) as calls:
            r = status.observe(self.report, self.loaded)
        self.assertIn("pci1234,5678", calls.call_args_list[0].args)
        self.assertEqual(r["state"], "linked")
        self.assertNotIn("hardware", r)
        self.assertIn("WPA2", status.summary(r))
        self.report["target"]["diagnostics"] = "unknown"
        with self.assertRaises(ValueError):
            status.evaluate(self.report, self.loaded, devices)

    def test_owner(self):
        self.assertEqual(self.result()["unsupported"], [103])
        saved = self.loaded
        self.loaded = "OTHER " + status.IDENTIFIER
        self.assertEqual(self.result()["state"], "different-package")
        self.loaded = saved
        self.bsd["BSD Name"] = "en6"
        self.assertEqual(self.result()["state"], "pairing")
        self.service["CFBundleIdentifier"] = "another"
        self.assertEqual(self.result()["state"], "other-driver")

    def test_radio(self):
        self.assertEqual(self.result()["state"], "linked")
        self.board["pair"] = 0
        with self.assertRaises(ValueError):
            self.result()
        self.front["protection"] = 1
        self.assertEqual(self.result()["state"], "linked")
        self.front["authorized"] = 0
        self.assertEqual(self.result()["state"], "disconnected")
        self.front.update(joins=5, abortReplies=7, joining=1)
        self.board["phase"] = 2
        self.assertEqual(self.result()["state"], "joining")
        self.assertIn("associating", status.summary(self.result()))
        self.front["enabled"] = 0
        self.assertEqual(self.result()["state"], "off")
        self.board["generation"] = 4
        self.assertEqual(self.result()["state"], "updating")
        self.board["isolated"] = 1
        self.assertEqual(self.result()["state"], "isolated")

    def test_faults(self):
        devices = self.devices()
        self.service["WATraffic"] = blob(status.TRAFFIC, flags=12)
        r = status.evaluate(self.report, self.loaded, devices)
        self.assertEqual(r["state"], "link-pending")
        self.service.update(WAFaultStep="online", WAFaultResult="runtime-not-ready")
        self.board.update(faultBoot=1, failures=1, online=0)
        self.assertIn("runtime-not-ready", status.summary(self.result()))
        self.board.update(boots=2, online=1)
        self.assertEqual(self.result()["state"], "linked")
        self.assertEqual(self.result()["faultResult"], "runtime-not-ready")

    def test_arp_progress_without_dhcp(self):
        self.front.update(tx4=0, rx4=0)
        initial = self.result()
        self.front.update(arpTx=4)
        sent = self.result()
        self.assertNotEqual(status.key(initial), status.key(sent))
        self.assertIn("ARP TX 4 RX 0", status.summary(sent))
        self.front.update(arpRx=1)
        received = self.result()
        self.assertNotEqual(status.key(sent), status.key(received))
        self.assertIn("ARP TX 4 RX 1", status.summary(received))
        self.assertIn("no bidirectional IP traffic yet", status.summary(received))

    def test_cached_lease(self):
        self.front.update(dhcpTx=2, dhcpRx=4)
        raw = plistlib.dumps(self.devices())
        ip = b"192.0.2.1"
        with patch.object(status, "capture", side_effect=[raw, ip, b"yiaddr = "+ip, raw]):
            r = status.observe(self.report, self.loaded)
        self.assertTrue(r["ipv4"] and r["leaseMatchesAddress"])
        self.assertFalse(r["dhcpLease"])
        self.assertIn("matching ACKs 0", status.summary(r))
        self.front.update(dhcpAck=1)
        newer = plistlib.dumps(self.devices())
        with patch.object(status, "capture", side_effect=[raw, ip, b"yiaddr = "+ip, newer]):
            late = status.observe(self.report, self.loaded)
        self.assertFalse(late["dhcpLease"])
        self.assertNotEqual(status.key(r), status.key(late))

    def test_capture(self):
        self.front.update(dhcpTx=2, dhcpRx=2, dhcpAck=1)
        raw = plistlib.dumps(self.devices())
        ip = b"192.0.2.1"
        with patch.object(status, "capture", side_effect=[raw, ip, b"yiaddr = "+ip+b"\n", raw]) as calls:
            r = status.observe(self.report, self.loaded)
        self.assertTrue(r["ipv4"] and r["dhcpLease"] and r["twoWayIP"])
        for i in (1, 2):
            self.assertEqual(calls.call_args_list[i].args[-1], "en7")
        self.assertNotIn("en7", json.dumps(r))
        self.assertNotIn("192.0.2", json.dumps(r))
        self.assertEqual(status.address_flags(b"169.254.7.8", b""), (False, False))
        self.assertEqual(status.address_flags(ip, b"yiaddr = 192.0.2.12"), (True, False))

    def test_switch_during_read(self):
        raw = plistlib.dumps(self.devices())
        self.front.update(session=5, tx4=0, rx4=0)
        newer = plistlib.dumps(self.devices())
        with patch.object(status, "capture", side_effect=[raw, b"192.0.2.1", b"", newer, newer, b"", b"", newer]):
            r = status.observe(self.report, self.loaded)
        self.assertFalse(r["ipv4"] or r["twoWayIP"])
        self.assertEqual(r["front"]["session"], 5)

    def test_layout(self):
        for fields, size in ((status.FRONT_V1, 74), (status.FRONT_V2, 83),
                             (status.FRONT_V3, 89), (status.FRONT, 95),
                             (status.BOARD, 81), (status.TRAFFIC, 15), (status.TRAFFIC_PULL, 29),
                             (status.ADDRESS, 17)):
            self.assertEqual(len(set(fields)), size)
            with self.assertRaises(ValueError):
                status.snapshot(blob(fields)[:-4], fields)
            with self.assertRaises(ValueError):
                status.snapshot(bytes(size*4), fields)

    def test_pull_queue(self):
        devices = self.devices()
        self.report["tx_pull"] = True
        with self.assertRaises(ValueError):
            status.evaluate(self.report, self.loaded, devices)
        def read(**fields):
            self.service["WATraffic"] = blob(status.TRAFFIC_PULL, starts=1, pauses=1, peak=128, **fields)
            return status.evaluate(self.report, self.loaded, devices)
        full = read(paused=1, depth=128, accepted=128, dequeued=128)
        self.assertIn("currently waiting for space", status.summary(full))
        self.assertIn("Queue-full drops 0", status.summary(full))
        waiting = read(signals=1, awaiting=1, accepted=128, dequeued=128)
        ready = read(signals=1, resumes=1, accepted=129, dequeued=129)
        self.assertNotEqual(status.key(full), status.key(waiting))
        self.assertNotEqual(status.key(waiting), status.key(ready))
        self.assertIn("currently waiting for packets", status.summary(waiting))
        self.assertIn("wake signals 1,", status.summary(ready))
        self.assertIn("resumed deliveries 1,", status.summary(ready))
        self.assertEqual(read(generation=1)["state"], "updating")
        self.report.pop("tx_pull")
        with self.assertRaises(ValueError):
            read()

    def test_channels(self):
        self.front["channel"] = 52
        with self.assertRaises(ValueError):
            self.result()
        self.service["WACountry"] = "00"
        with self.assertRaises(ValueError):
            self.result()

    def linked(self, **fields):
        self.front.update(fields)
        return dict(self.result(), ipv4=True, dhcpLease=bool(self.front.get("dhcpAck")), twoWayIP=True)

    def test_session_only(self):
        c = status.Coverage()
        c.update(self.linked(switched=1, on=2, off=2, wakes=4, sleeps=4))
        self.assertEqual(c.seen, {"high", "personal"})
        self.board.update(renewals=2)
        c.update(self.linked(tx4=7, rx4=9, dhcpAck=1))
        c.update(self.linked(tx4=8, rx6=1))
        self.assertEqual(c.seen, {"high", "personal", "lease"})
        c.update(self.linked(session=9, connects=3, rx4=10))
        self.assertNotIn("switch", c.seen)
        self.assertNotIn("renewal", c.seen)
        c.update(self.linked(session=11, connects=4, protection=1, channel=6, on=3, off=3))
        self.assertEqual(c.seen, {"high", "low", "open", "personal", "lease", "switch", "power"})
        c.update(self.linked(session=14, connects=5, protection=2, switched=0, wakes=5, sleeps=5))
        self.board.update(renewals=3)
        c.update(self.linked())
        c.update(self.linked(tx6=1, rx6=1))
        self.assertNotIn("renewal", c.seen)
        c.update(self.linked(tx6=2, rx6=3))
        self.assertEqual(c.report("id")["pending"], ["retry"])

    def test_wcl_history(self):
        source=dict(self.linked(),mode="he80")
        one=dict.fromkeys(status.WCL,0)
        one.update(version=4,hotReads=2,txMbps=54,window=8,settingValid=1,rtsApplied=32,qosTight=1,rtsTight=1)
        two=dict(one,txVoice=4,txMbps=866,generation=1)
        three=dict(two,qosRestored=1,rtsRestored=1,window=0,rtsApplied=2347,powerApplied=1)
        def record(values,generation):
            return dict(source,wclProbe=dict(values,generation=generation),
                        front=dict(source["front"],generation=generation),
                        board=dict(source["board"],generation=generation))
        first,second,last=record(one,1),record(two,2),record(three,3)
        self.assertEqual(status.key(first),status.key(second))  # Sample ordinary totals and rate changes without emitting events
        self.assertNotEqual(status.key(second),status.key(last))
        # The first zero-status reply differs from no command. Later replies with the same status contribute to interval samples only.
        for name in ("rtsReplies","powerReplies"):
            ack=record(dict(one,**{name:1}),2)
            self.assertNotEqual(status.key(first),status.key(ack))
            self.assertEqual(status.key(ack),status.key(record(dict(one,**{name:2}),3)))
        intervals=status.Intervals()
        self.assertIsNone(intervals.sample(first,1000))
        middle=intervals.sample(second,2000)
        self.assertEqual(middle["wclProbe"]["txVoice"],4)
        self.assertEqual(middle["levels"]["txMbps"],866)
        final=intervals.sample(last,3000)
        self.assertNotIn("rtsApplied",final["wclProbe"])
        self.assertEqual(final["levels"]["window"],0)
        self.assertEqual(final["levels"]["rtsApplied"],2347)
        self.assertEqual(final["wclProbe"]["rtsRestored"],1)
        refused=dict(three,linkRefused=1,rtsRefused=1,rtsStatus=0x80001234,rtsReplies=3,rtsReplyTarget=32)
        both=dict(refused,powerRefused=1,powerStatus=0xfffffffe,powerReplies=2,powerApplied=0)
        self.assertNotEqual(status.key(record(refused,4)),status.key(record(both,4)))
        self.assertEqual(intervals.sample(record(refused,4),3500)["levels"]["rtsStatus"],0x80001234)
        delta=intervals.sample(record(both,5),3700)
        self.assertEqual(delta["levels"]["powerStatus"],0xfffffffe)
        self.assertEqual(delta["wclProbe"]["powerReplies"],2)
        self.assertEqual(delta["levels"]["rtsReplies"],3)
        self.assertEqual(delta["levels"]["rtsReplyTarget"],32)
        self.assertEqual(delta["wclProbe"]["rtsReplies"],0)
        self.assertNotIn("rtsStatus",delta["wclProbe"])
        self.assertIsNone(intervals.sample(record(dict(one,txVoice=5),6),4000))

    def test_watch(self):
        one = self.linked()
        self.board["renewals"] = 1
        two = self.linked()
        three = self.linked(tx4=4, rx4=3)
        four = self.linked(tx4=6, rx4=7)
        out = io.StringIO()
        with (tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(out),
              patch.object(status, "candidate", return_value=self.report), patch.object(status, "loading"),
              patch.object(status, "observe", side_effect=[one, two, three, four, KeyboardInterrupt(), one,
                                                           KeyboardInterrupt()]), patch.object(status.time, "sleep")):
            folder = Path(tmp)
            status.check(folder, watch=True)
            self.assertIn("group key update", out.getvalue())
            history = (folder/"events.jsonl").read_text().splitlines()
            self.assertEqual(len(history), 3)
            self.assertEqual(json.loads(history[-1]), dict(three, observed=json.loads(history[-1])["observed"]))
            self.assertEqual(json.loads((folder/"observation.json").read_text()), four)
            path = folder/"summary.json"
            self.assertIn("renewal", json.loads(path.read_text())["observed"])
            status.check(folder, watch=True)
            self.assertIn("renewal", json.loads(path.read_text())["pending"])

    def test_watch_timing_even_without_state_change(self):
        a=self.linked()
        def sample(generation,slots):
            return dict(a,clockProbe=dict(generation=generation,slots=slots,changes=0,samples=0,
                        session=1,stampUs=generation*1000,slot=[dict(serial=slots,flags=1)],change=[],sample=[]),
                        monitorProbe=dict(available=0,compared=0,different=0,peer=[],packets=[0]*5))
        one,two=sample(5,1),sample(6,4)
        with (tempfile.TemporaryDirectory() as tmp,contextlib.redirect_stdout(io.StringIO()),
              patch.object(status,"candidate",return_value=self.report),patch.object(status,"loading"),
              patch.object(status,"observe",side_effect=[one,one,two,KeyboardInterrupt()]),
              patch.object(status.time,"sleep")):
            status.check(Path(tmp),watch=True)
            rows=[json.loads(r) for r in (Path(tmp)/"timing.jsonl").read_text().splitlines()]
            self.assertEqual([r["generation"] for r in rows],[5,6])
            self.assertEqual(rows[-1]["unobserved"]["slot"],2)
            self.assertEqual(rows[-1]["slot"][0]["serial"],4)

    def test_other_boot_keeps_previous_observations(self):
        names = ("summary.json", "observation.json", "events.jsonl")
        with (tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()),
              patch.object(status, "candidate", return_value=self.report),
              patch.object(status, "loading") as loaded, patch.object(status, "capture") as capture):
            folder = Path(tmp)
            for name in names:
                (folder/name).write_text("previous")
            for mode in ("different-package", "not-loaded", "other-driver"):
                loaded.return_value = self.loaded.replace("TARGET", "M1") if mode == "different-package" else ""
                if mode == "other-driver":
                    self.service["CFBundleIdentifier"] = "other"
                capture.return_value = plistlib.dumps(self.devices())
                for watch in (False, True):
                    with self.subTest(mode=mode, watch=watch):
                        with self.assertRaisesRegex(ValueError, status.LABELS[mode]):
                            status.check(folder, watch=watch)
                        for name in names:
                            self.assertEqual((folder/name).read_text(), "previous")

    def test_join_preflight(self):
        self.front.update(authorized=0, connects=0, readyPosts=1, availabilityReceived=1)
        before = self.result()
        self.assertIn("ready notifications queued 1,", status.summary(before))
        self.front.update(latencyCalls=2, addressCalls=1, addressCode=0xe00002d8)
        middle = self.result()
        self.assertNotEqual(status.key(before), status.key(middle))
        self.assertIn("Low-latency queries 2,", status.summary(middle))
        self.assertIn("last address setting returned 0xe00002d8", status.summary(middle))
        self.front.update(associateCalls=1, addressCode=0, associateCode=0xe00002c7)
        after = self.result()
        self.assertNotEqual(status.key(middle), status.key(after))
        self.assertIn("join requests 1, accepted 0,", status.summary(after))
        self.assertIn("last join request returned 0xe00002c7", status.summary(after))
        self.assertNotIn("last address setting", status.summary(after))

    def test_link_callbacks(self):
        self.front.update(authorized=0, lastCause=1, joins=1, associateCalls=1, enumCalls=1)
        before = self.result()
        self.assertIn("Interface enumerations 1.", status.summary(before))
        self.front.update(fastLaneCalls=1, fastLaneCode=0xe00002c7)
        rejected = self.result()
        self.assertNotEqual(status.key(before), status.key(rejected))
        self.assertIn("enable returned 0xe00002c7", status.summary(rejected))
        self.assertIn("system requested disconnect", status.summary(rejected))
        self.assertIn("Link completion callbacks 0.", status.summary(rejected))
        self.front.update(authorized=1, lastCause=0, fastLaneCalls=2, fastLaneCode=0)
        linked = self.result()
        self.front.update(linkDoneCalls=1)
        complete = self.result()
        self.assertNotEqual(status.key(linked), status.key(complete))
        self.assertIn("disable succeeded", status.summary(complete))
        self.assertIn("Link completion callbacks 1.", status.summary(complete))

    def test_controller_publication(self):
        self.front.update(firmwarePosts=1, firmwareReceived=1, linkPending=1, linkErrors=1)
        pending = self.result()
        self.assertEqual(pending["state"], "link-pending")
        self.front.update(linkPending=0, linkUps=1)
        self.assertEqual(self.result()["state"], "linked")
        self.assertEqual(status.snapshot(blob(status.FRONT_V3), status.FRONT)["version"], 3)

    def test_address_probe(self):
        key = self.report["inputs_sha256"]
        self.assertNotEqual(status.input_key(key, False), status.input_key(key, True))
        self.assertNotEqual(status.input_key(key, True), key)
        self.report["address_probe"] = True
        self.assertEqual(self.result()["state"], "probe-missing")
        self.service["WAAddressProbe"] = blob(status.ADDRESS, generation=1)
        self.assertEqual(self.result()["state"], "updating")
        self.front.update(firmwarePosts=1, firmwareReceived=1, linkUps=2, linkDowns=1)
        raw = blob(status.ADDRESS, hwReads=2, hwAfter49=1, applied=1, joinFactory=1,
                   checked=12, arp=2, badSha=1, dhcp=4, badChaddr=2)
        self.service["WAAddressProbe"] = raw
        good = self.result()
        self.assertIn("DHCP 2/4", status.summary(good))
        self.assertIn("factory", status.summary(good))
        self.assertNotIn("WAAddressProbe", json.dumps(good))
        self.service["WAAddressProbe"] = blob(status.ADDRESS, applied=2)
        self.assertNotEqual(status.key(good), status.key(self.result()))
        self.service["WAAddressProbe"] = blob(status.ADDRESS, applied=3)
        with self.assertRaises(ValueError):
            self.result()

    def test_duplex_probe(self):
        self.report["address_probe"] = True
        self.service["WAAddressProbe"] = blob(status.ADDRESS, applied=2)
        self.assertNotIn("duplexProbe", self.result())  # Legacy build with address probe only
        self.report["duplex_probe"] = True
        self.assertEqual(self.result()["state"], "probe-missing")
        self.service["WADuplexProbe"] = blob(status.DUPLEX, generation=1)
        self.assertEqual(self.result()["state"], "updating")
        self.service["WADuplexProbe"] = blob(status.DUPLEX, dataPeak=16, yields=8, resumes=7,
                                             hwGroup=2, rawGroup=4, rawOpened=3, groupInput=4, groupArp=1)
        good = self.result()
        self.assertEqual(good["duplexProbe"]["resumes"], 7)
        self.assertIn("limit reached 8, TX resumed 7.", status.summary(good))
        self.assertIn("software authentication succeeded 3", status.summary(good))
        self.assertIn("including ARP 1", status.summary(good))
        self.service["WADuplexProbe"] = blob(status.DUPLEX, rawGroup=3, rawOpened=3, groupArp=2)
        self.assertNotEqual(status.key(good), status.key(self.result()))
        self.service["WADuplexProbe"] = b""
        with self.assertRaises(ValueError):
            self.result()

    def test_media_and_link(self):
        def request(fd, cmd, query):
            self.assertEqual(len(query), 44)
            name, *empty = struct.unpack("=16siiiiiQ", query)
            self.assertEqual(name.rstrip(b"\0"), b"en7")
            self.assertFalse(any(empty))
            self.assertIn(cmd, (0xc02c6938, 0xc02c6948))
            return struct.pack("=16siiiiiQ", name, 128, 0, 3, 128, 2, 0)
        with patch.object(status.fcntl, "ioctl", side_effect=request), \
                patch.object(status.subprocess, "run") as run:
            run.return_value.stdout = "<dictionary> {\n Active : TRUE\n}\n"
            link = status.link_evidence("en7")
            self.assertEqual(link["media"], link["xmedia"])
            self.assertEqual(link["media"]["count"], 2)
            self.assertTrue(link["active"] and link["media"]["active80211"])
            run.return_value.stdout = " Active : FALSE\n"
            self.assertIs(status.link_evidence("en7")["active"], False)
        with patch.object(status.fcntl, "ioctl", side_effect=OSError(102, "unsupported")), \
                patch.object(status.subprocess, "run") as run:
            run.return_value.stdout = "  No such key\n"
            link = status.link_evidence("en7")
            self.assertTrue(link["missing"])
            self.assertIsNone(link["active"])
            self.assertEqual(link["media"], {"errno": 102})
            with self.assertRaises(ValueError):
                status.link_evidence("en1\nshow State:")

    def test_sample_link_probe(self):
        self.report["address_probe"] = True
        self.service["WAAddressProbe"] = blob(status.ADDRESS, applied=2)
        self.front.update(authorized=0, session=0)
        same = plistlib.dumps(self.devices())
        with patch.object(status, "capture", return_value=same) as capture, \
                patch.object(status, "link_evidence", return_value={"active": False}) as link:
            item = status.observe(self.report, self.loaded)
            link.assert_called_once_with("en7")
            self.assertEqual(capture.call_count, 2)
            self.assertEqual(item["state"], "disconnected")
            self.assertFalse(item["link"]["active"])
            self.assertNotIn("ipv4", item)

    def test_second_hardware_build(self):
        devices = self.devices()
        old = blob(status.FRONT_V2, paired=1, enabled=1, state=6, ready=1, mask5=1 << (164-160),
                   joins=3, associateCalls=3, connects=3, leaves=3, lastCause=1)
        self.service["WAStation"] = old
        result = status.evaluate(self.report, self.loaded, devices)
        self.assertIn("accepted 3.", status.summary(result))
        self.assertIn("Fast Lane settings rejected", status.summary(result))
        self.assertNotIn("fastLaneCalls", result["front"])
        with self.assertRaises(ValueError):
            status.snapshot(struct.pack("<I", 3) + old[4:], status.FRONT)
        with self.assertRaises(ValueError):
            status.snapshot(old + bytes(24), status.FRONT)

    def test_first_hardware_build(self):
        devices = self.devices()
        original = blob(status.FRONT_V1, paired=1, enabled=1, state=6, ready=1, mask1=1 << (54-32))
        self.service["WAStation"] = original
        result = status.evaluate(self.report, self.loaded, devices)
        self.assertIn("rejected the low-latency query", status.summary(result))
        self.assertNotIn("latencyCalls", result["front"])
        with self.assertRaises(ValueError):
            status.snapshot(struct.pack("<I", 2) + original[4:], status.FRONT)
        with self.assertRaises(ValueError):
            status.snapshot(original + bytes(36), status.FRONT)

    def test_rejected(self):
        self.front.update(authorized=0, invalid=1, unsupported=2)
        msg = status.summary(self.result())
        self.assertIn("invalid format 1", msg)
        self.assertIn("Unsupported configurations rejected 2", msg)
