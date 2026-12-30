"""Build raw records independently of the driver encoder. Test diagnostic files without accessing hardware."""
import struct
import unittest
import io
import json
from contextlib import redirect_stdout
from unittest.mock import patch
from copy import deepcopy

from tools.analysis import diagnostics as status
from tools.analysis import awdl_timeline
from tools.analysis.awdl_capture import Capture, captures, peer_slot_check, projected


def sequence():
    data=bytearray(41768)
    struct.pack_into("<8I",data,0,2,7,1,2,1,0,0,0)
    # Introduce mismatches in both directions. Only the on-air sequence permits slot 0, only the system permits slot 1, and slot 2 offers no local opportunity.
    off=32
    struct.pack_into("<6Q",data,off,1000,1010,1060,1050,24,980)
    fields=[3,2,10,4,7,5,11,149,4,2,16,4,27,1023,0xe8030000,0,3,4,3,3,3,3,3,0,
            7,16,4,8,16,8,16,6]
    struct.pack_into("<32I",data,off+48,*fields)
    struct.pack_into("<8B",data,off+176,1,3,3,0,4,3,255,255)
    for offset,items in ((184,[149,0,6]),(216,[124,0,81]),(248,[149,149,0]),
                         (264,[149,149,0]),(296,[149,149,0]),(328,[0,149,0])):
        data[off+offset:off+offset+len(items)]=bytes(items)
    struct.pack_into("<4I",data,off+360,9,8,4,0)
    struct.pack_into("<2I",data,36128,2,0)
    for index,kind in enumerate((1,4)):
        struct.pack_into("<4Q3I4B32s",data,36136+index*88,951+index,24,24,20 if not index else 0,
                         3,2,8,kind,0,3 if not index else 0,0,bytes([149,149,0]) if not index else b"")
    return data


def common():
    data=bytearray(108328)
    struct.pack_into("<8I",data,0,2,7,1,1,4,0,2,3)
    struct.pack_into("<8Q8I",data,32,91,1100,1300,1450,1451,1470,71,24,3,2,27,5,6,10,4095-16,1)
    struct.pack_into("<4I",data,128,9,27,31,10)
    struct.pack_into("<7Q26I",data,57376,1200,71,9,5000,1600,4000,7,
                     3,2,11,6,0,149,13,12,6,2,5,60,7,19,8,2,1,1,1,6,2,50,1,1,0,0)
    for i,t in enumerate((1120,1160,1162,1190)):
        struct.pack_into("<3Q6I",data,98336+48*i,t,71,0,3,2,i+1,int(i==1),3,60000)
    return data


def hardware():
    data=bytearray(47144)
    struct.pack_into("<8I",data,0,2,7,1,1,0,0,1,3)
    struct.pack_into("<6Q4I8B",data,32,71,1122,1125,1150,1154,20,3,2,0,1,40,1,9,4,0,0,0,0)
    struct.pack_into("<4Q3I2H4BI",data,18464,91,71,1304,1449,3,2,0x720003,114,14,14,3,4,3,8)
    return data


def samples():
    def row(generation):
        return dict(candidate="local",capture=8,stampUs=900+700*generation,unobserved={},
                    boots=3,sequenceProbe=dict(count=generation,cacheEdges=2*generation),stepProbe=dict(packets=generation,
                    decisions=generation,guards=4*generation,lostPost=0,suppressed=2*generation),
                    mtStep=dict(commands=generation,frames=generation,lost=0,mismatches=0,offHits=1,onHits=3))
    head=row(0)
    end=row(1)
    for decode,raw in ((status.step_probe,common),(status.sequence_probe,sequence),(status.cost_probe,hardware)):
        end.update({k:v for k,v in decode(bytes(raw())).items() if isinstance(v,list)})
    end["slot"]=[dict(serial=6,session=2,channel=149,index=0,plan=11,operation=71)]
    end["tx"]=[dict(end["hwPacket"][0],serial=8,completed=True,kind="data")]
    return head,end


class StepZero(unittest.TestCase):
    def test_rx_ba_open_and_history(self):
        # Encode a wrap past 4095. Bits 0 and 2 represent 4095 and 1, leaving a hole at SN 0.
        raw=common()+bytearray(8*120+8+32*48)
        struct.pack_into("<I",raw,0,5)
        start=109288
        clock=dict(generation=7,stampUs=1600,changes=0,samples=0,slots=0,slot=[],change=[],sample=[])
        def sample():
            return dict(candidate="dev",state="linked",board=dict(boots=3),clockProbe=clock,monitorProbe={},
                        stepProbe=status.step_probe(bytes(raw)),sequenceProbe=status.sequence_probe(bytes(sequence())))
        journal=status.TimingJournal()
        head=journal.sample(sample())
        cap=Capture(head)
        struct.pack_into("<I",raw,start,1)
        struct.pack_into("<4Q2IH6B",raw,start+8,1700,3100,736,5,3,2,4095,0,8,1,149,7,1)
        clock.update(generation=8,stampUs=3500)
        end=journal.sample(sample())
        self.assertNotIn("rxOpen",end["stepProbe"])
        row,=end["rxOpen"]
        self.assertEqual((row["ssn"],row["tid"],row["operation"],row["adopted"]),(4095,0,736,5))
        cap.consume(end)
        clock.update(generation=9,stampUs=4500)
        later=journal.sample(sample())
        self.assertEqual(later["rxOpen"],[])
        cap.consume(later)
        result=cap.summary()["counters"]
        self.assertEqual([result[k] for k in ("rxBaOpened","rxBaOverlap","rxBaHeadSeen","rxBaAdopted")],
                         [1,1,1,2])
        # Reject reversed time, values outside the negotiated width, invalid SSNs/TIDs and newer lengths in older versions.
        for offset,fmt,value in ((0,"Q",3200),(24,"Q",256),(40,"H",4096),(42,"B",8),(43,"B",65)):
            bad=raw.copy()
            struct.pack_into("<"+fmt,bad,start+8+offset,value)
            with self.assertRaises(ValueError):
                status.step_probe(bytes(bad))
        raw[0]=4
        with self.assertRaises(ValueError):
            status.step_probe(bytes(raw))
        self.assertNotIn("rxOpen",status.step_probe(bytes(raw[:start])))

    def test_peer_clock_and_slot(self):
        raw=common()+bytearray(8*120)
        raw[0]=4
        head,end=samples()
        for high,kind,slot in ((0,"bootstrap",None),(1,"sameRoot",0),(3+4*15,"independent",15),
                               (67+8,"psfCache",2),(128,"unicast",None)):
            struct.pack_into("<I",raw,32+64+6*4,(4095-16)|(high<<16))
            end["packet"]=status.step_probe(bytes(raw))["packet"]
            cap=Capture(head)
            cap.consume(end)
            row=next(cap.chains())
            self.assertEqual((row["peerClock"],row["peerIndex"]),(kind,slot))
            self.assertEqual(cap.summary()["peerClocks"],{kind:1})
        for high in (2,4,65,129):
            struct.pack_into("<I",raw,32+64+6*4,high<<16)
            with self.assertRaises(ValueError):
                status.step_probe(bytes(raw))

    def test_independent_projection(self):
        head,end=samples()
        seq=end["sequence"][0]
        p=end["packet"][0]
        seq.update(root=6,flags=seq["flags"]&~64,down=64)
        p.update(peerClock="independent",peerIndex=2,flags=(p["flags"]&~2048)|(11<<16))
        end["slot"][0].update(channel=6,index=0)
        cap,=captures([head,end])
        self.assertEqual(cap.summary()["peerSlotCheck"],{"match":1})
        self.assertEqual(next(cap.chains())["evidence"],"unknown")  # cannot substitute for a same-tree Apple table lookup
        self.assertEqual(peer_slot_check(seq,p,149),"otherChannel")
        self.assertEqual(peer_slot_check(seq,dict(p,peerIndex=0),6),"otherSlot")
        for fields in (dict(down=0),dict(lifetime=25),dict(key=28),dict(counter=9),dict(source=1)):
            self.assertEqual(peer_slot_check(dict(seq,**fields),p,6),"unknown")
        p["sample"]=0
        cap,=captures([head,end])
        self.assertEqual(cap.summary()["peerSlotCheck"],{"unknown":1})
        # With five slots, the cycle does not divide 65536 evenly. Wrap the AW number before lookup.
        edge=dict(seq,receivedUs=100000,submitUs=100010,counter=65535,down=1,
                  count=5,wire=[149,0,0,6,0])
        self.assertEqual(peer_slot_check(edge,dict(p,peerIndex=3,submitUs=101023),6),"match")
        self.assertEqual(peer_slot_check(edge,dict(p,peerIndex=0,submitUs=101024),149),"match")
        self.assertEqual(peer_slot_check(edge,dict(p,peerIndex=0,submitUs=100000+20*65536),149),"unknown")

    def test_direct_tx_description(self):
        raw=hardware()+bytes(512*8)
        raw[0]=3
        at=18464+56
        struct.pack_into("<HH4B",raw,at,1430,600,8,7,1,3)
        row=status.cost_probe(bytes(raw))["hwPacket"][0]
        self.assertEqual((row["frameBytes"],row["reserveUs"],row["depth"],row["alreadyPending"],
                          row["life64Tu"],row["autoRate"],row["aggregationAllowed"]),(1430,600,8,7,1,True,True))
        raw[at+6]=128
        with self.assertRaises(ValueError):
            status.cost_probe(bytes(raw))

    def test_batch_projection(self):
        head,end=samples()
        data=common()
        off=57376+7*8
        struct.pack_into("<II",data,off+6*4,17,(3<<8)|2)
        struct.pack_into("<I",data,off+20*4,1)
        struct.pack_into("<I",data,off+23*4,7)
        end["decision"]=status.step_probe(bytes(data))["decision"]
        capture,=captures([head,end])
        gate=capture.summary()["gateRows"]
        self.assertEqual((gate["currentOnly"],gate["projectionOnly"],gate["unknown"]),(1,1,1))
        struct.pack_into("<I",data,off+7*4,(1<<8)|2)
        with self.assertRaises(ValueError):
            status.step_probe(bytes(data))

    def test_arbitration(self):
        head,end=samples()
        data=common()
        # After seven timestamps, words 7 and 8 hold event and action. Preserve legacy event semantics.
        off=57376+7*8
        struct.pack_into("<II",data,off+6*4,15,2)
        struct.pack_into("<I",data,off+20*4,5)
        end["decision"]=status.step_probe(bytes(data))["decision"]
        capture,=captures([head,end])
        self.assertEqual(capture.summary()["arbitration"],{"scan/scanDeadline":1})
        for index in (7,20):
            bad=bytearray(data)
            struct.pack_into("<I",bad,off+index*4,100)
            with self.assertRaises(ValueError):
                status.step_probe(bytes(bad))

    def test_independent_layout(self):
        head,end=samples()
        cap,=captures([head,end])
        stats=cap.summary()
        self.assertTrue(stats["completeCoverage"])
        self.assertEqual(dict(stats["slotComparisons"]),dict(eligible=2,wireOnly=1,appleOnly=1,rawDifference=3,filtered=0))
        self.assertEqual(stats["edgeSyncUs"]["median"],40)
        self.assertEqual(stats["decisions"]["scanConflict"],1)
        self.assertEqual(stats["durationsUs"]["powerOffSleep"]["median"],20)
        self.assertEqual(stats["durationsUs"]["syncStart-syncEnd"]["median"],40)
        self.assertEqual(stats["durationsUs"]["draining-drained"]["median"],28)
        p,=cap.chains()
        self.assertEqual(p["state"],"matched")
        self.assertEqual(p["attempts"],3)
        self.assertTrue(p["crossed"] and p["after41"] and p["wire"] and not p["apple"])
        self.assertEqual(p["submitToFreeUs"],145)
        self.assertEqual(p["retries"],1)
        visit,=cap.visits()
        self.assertEqual(len(visit["protection"]),4)
        self.assertEqual(visit["tx"][0]["id"],p["id"])

    def test_wake_and_descriptor_groups(self):
        head,end=samples()
        for v,name in zip(end["guard"],("doze","wake","wake","served")):
            v["event"]=name
        cap,=captures([head,end])
        self.assertEqual(cap.summary()["durationsUs"]["wake-served"]["median"],30)
        self.assertFalse(cap.summary()["txDescriptors"])  # Legacy probes have no TXD mode.
        for auto,ba,mode in ((False,False,"fixed"),(True,False,"auto"),(True,True,"auto+baAllowed")):
            end["hwPacket"][0].update(depth=2,life64Tu=1,reserveUs=600,alreadyPending=0,
                                       frameBytes=127,autoRate=auto,aggregationAllowed=ba)
            cap,=captures([head,end])
            self.assertEqual(cap.summary()["txDescriptors"],{"149/"+mode:dict(frames=1,miss=0,over40ms=0)})
        end["packet"][0]["flags"]&=~1
        end["hwPacket"][0]["status"]=1
        end["slot"][0]["channel"]=6
        cap,=captures([head,end])
        self.assertEqual(cap.summary()["txDescriptors"],{"6/auto+baAllowed":dict(frames=1,miss=1,over40ms=0)})
        end["tx"][0]["token"]+=1
        cap,=captures([head,end])
        self.assertFalse(cap.summary()["txDescriptors"])

    def test_phase_and_lifetimes(self):
        head,end=samples()
        master=dict(session=2,parent=1,root=1,flags=0,serial=1)
        head["change"]=[master]
        end["change"]=[dict(master,serial=2),dict(master,serial=3,root=2)]
        raw=io.StringIO("\n".join(map(json.dumps,(head,end))))
        out=io.StringIO()
        with patch("sys.argv",["awdl_timeline.py","synthetic","--step0","--boot","3","--jsonl"]), \
             patch("pathlib.Path.open",return_value=raw), redirect_stdout(out):
            awdl_timeline.main()
        result=json.loads(out.getvalue())
        self.assertEqual(result["cacheEdges"],dict(add=1,posted=1,sameAddressRebuild=1))
        self.assertEqual(result["references"],dict(masterChanged=1,sameReference=1))
        self.assertEqual(result["protection"],dict(powerOffInSync=1))
        self.assertEqual(end["sequence"][0]["previousSample"],9)
        self.assertEqual(result["lookupUs"]["before"]["median"],8)
        self.assertEqual(result["lookupUs"]["after"]["median"],4)
        self.assertEqual(result["comparableAdmissions"],{"cross-cachedOnly":1})
        self.assertFalse(result["hardUpperBoundGuaranteed"])

    def test_subset_and_rejected_command(self):
        head,end=samples()
        end["packet"][0]["pullSlot"]=end["packet"][0]["sendSlot"]
        end["command"][0]["operation"]=72
        cap,=captures([head,end])
        self.assertEqual(cap.summary()["comparableAdmissions"],{"same-cachedOnly":1})
        self.assertEqual(cap.summary()["protection"],dict(powerOffUnpaired=1))
        end["command"][0].update(kind="rts",status=0x80000023,ok=False)
        end["sequence"][0]["checkedUs"]=1301
        cap,=captures([head,end])
        self.assertEqual(cap.summary()["commandFailures"],{"rts-status-80000023":1})
        self.assertFalse(cap.summary()["comparableAdmissions"])
        self.assertEqual(next(cap.chains())["evidence"],"lateRead")
        end["unobserved"]["sequence"]=3
        cap,=captures([head,end])
        self.assertEqual(cap.summary()["announcements"],{"ringGap":1})
        self.assertFalse(cap.summary()["slotComparisons"])
        self.assertEqual(next(cap.chains())["state"],"matched")
        end["tx"]=[]
        cap,=captures([head,end])
        self.assertEqual(next(cap.chains())["state"],"missingVisit")

    def test_cross_band_uses_programmed_channel(self):
        head,end=samples()
        end["mark"]=[dict(serial=91,boot=3,operation=71,stage="begin",toCh=6,value=149,detail=161)]
        end["command"][0].update(kind="bssRemove",programmedCh=161,toCh=6)
        cap,=captures([head,end])
        self.assertEqual(cap.summary()["durationsUs"]["bssRemove-161-to-6"]["median"],28)
        self.assertNotIn("bssRemove-149-to-6",cap.summary()["durationsUs"])
        end["command"][0]["programmedCh"]=149
        cap,=captures([head,end])
        self.assertEqual(cap.summary()["durationsUs"]["bssRemove-unverified-to-6"]["n"],1)
        self.assertNotIn("bssRemove-161-to-6",cap.summary()["durationsUs"])
        self.assertEqual(projected(dict(end["sequence"][0],localCount=32))["reason"],"incompatibleShape")

    def test_cross_band_order(self):
        def summary(names,gap=False,programmed=36,legacy=False):
            head,end=samples()
            end["mark"]=[dict(serial=91,boot=3,operation=71,stage="begin",fromCh=36,
                              toCh=6,atUs=1200,value=149,detail=36)]
            if legacy:
                end["guard"][-1].update(event="served",atUs=1480)
            else:
                end["mark"].append(dict(serial=92,boot=3,operation=71,stage="closed",atUs=1480))
            # All four commands share a timestamp in the test clock. Order them by serial.
            end["command"]=[dict(end["command"][0],serial=i+1,kind=name,toCh=6,
                                 programmedCh=programmed,submitUs=1250,dmaUs=1250,
                                 replyUs=1250,doneUs=1250,sleptUs=0) for i,name in enumerate(names)]
            end["mtStep"]["commands"]=len(names)
            if gap:
                end["unobserved"]["command"]=1
            cap,=captures([head,end])
            return cap.summary()["crossBand"]
        early=["staRemove","bssRemove","pathOut","switchOut"]
        old=early[2:]+early[:2]
        key="36/36->6/"
        self.assertEqual(summary(early)[key+"beforePath"],
                         dict(visits=1,withData=1,frames=1,pending=0,miss=0,over40ms=0))
        self.assertEqual(summary(early),summary(early,legacy=True))
        self.assertIn(key+"afterSwitch",summary(old))
        self.assertIn(key+"afterSwitch",summary(old+["pathBack","switchBack"]+early[:2]))
        self.assertIn(key+"afterSwitch",summary(old+["switchBack"]+early[:2]))
        self.assertIn(key+"mismatch",summary(early,programmed=149))
        self.assertIn(key+"ringGap",summary(early,gap=True))
        self.assertIn(key+"noSwitch",summary(early[:2]))
        self.assertIn(key+"incomplete",summary(early[:-1]))
        self.assertIn(key+"mixed",summary([early[0],*early[2:],early[1]]))
        self.assertIn(key+"multiple",summary(early+early[:2]))

    def test_slot_permutations_and_unavailable(self):
        r=status.sequence_probe(bytes(sequence()))["sequence"][0]
        self.assertEqual((projected(r)["wireOnly"],projected(r)["appleOnly"]),(1,2))
        self.assertEqual(projected(dict(r,filtered=1))["eligible"],2)
        self.assertEqual(projected(dict(r,afterCount=2))["reason"],"incompatibleShape")
        for mask,why in ((2,"notAdmitted"),(32,"changedPlan"),(64,"differentRoot"),
                         (128,"unordered"),(512,"notPaired")):
            self.assertEqual(projected(dict(r,flags=r["flags"]&~mask))["reason"],why)
        for state in (0,2,3,4,5):
            self.assertNotIn("eligible",projected(dict(r,state=state)))

    def test_unknown_completion(self):
        offset=32+8*8+6*4
        for flag,state in ((16384,"reclaimedOnly"),(32768,"sentWithoutAckInfo")):
            data=common()
            struct.pack_into("<I",data,offset,flag|32|64|256)
            head,end=samples()
            end["packet"]=status.step_probe(bytes(data))["packet"]
            cap,=captures([head,end])
            row,=cap.chains()
            self.assertEqual(row["state"],state)
            self.assertIsNone(row["ack"])
            self.assertTrue(row["returned"] and not row["reported"])
            self.assertFalse(cap.summary()["submissions"])
            for conflict in (1,128,512,16384|32768,65536):
                struct.pack_into("<I",data,offset,flag|conflict)
                with self.assertRaises(ValueError):
                    status.step_probe(bytes(data))
            struct.pack_into("<I",data,offset,flag)
            struct.pack_into("<Q",data,32+3*8,0)
            with self.assertRaises(ValueError):
                status.step_probe(bytes(data))

    def test_fail_closed(self):
        for decode,raw in ((status.step_probe,common),(status.sequence_probe,sequence),(status.cost_probe,hardware)):
            with self.assertRaises(ValueError):
                decode(bytes(raw()[:-1]))
        for decode,raw,where,value in ((status.sequence_probe,sequence,32+48+14*4,1000),
                                       (status.sequence_probe,sequence,32+48+30*4,99),
                                       (status.step_probe,common,32+8*3,1299),
                                       (status.cost_probe,hardware,18464+40,0x710003)):
            data=raw()
            struct.pack_into("<I",data,where,value)
            with self.assertRaises(ValueError):
                decode(bytes(data))

    def test_join_is_not_nearest_time(self):
        for key,field,value,reason in (("hwPacket","boot",4,"noUniqueToken"),
                                      ("hwPacket","session",4,"noUniqueToken"),
                                      ("hwPacket","operation",72,"wrongOperation"),
                                      ("tx","token",115,"visitMismatch"),
                                      ("tx","operation",72,"visitMismatch"),
                                      ("tx","wcid",15,"visitMismatch"),
                                      ("tx","reportedWcid",15,"visitMismatch"),
                                      ("tx","hasPair",False,"visitMismatch"),
                                      ("tx","ring",2,"visitMismatch"),
                                      ("tx","kind","umi","visitMismatch"),
                                      ("hwPacket","visitRow",0,"missingVisit"),
                                      ("hwPacket","status",1,"completionMismatch")):
            head,end=samples()
            end[key][0][field]=value
            cap,=captures([head,end])
            p,=cap.chains()
            self.assertEqual(p["state"],reason)
        for key,field in (("packet","lifetime"),("sequence","key"),("slot","plan")):
            head,end=samples()
            end[key][0][field]+=1
            cap,=captures([head,end])
            self.assertEqual(next(cap.chains())["evidence"],"unknown")

    def test_mutable_decision_count(self):
        head,end=samples()
        end["decision"][0]["repeats"]=2
        again=deepcopy(end)
        again["stampUs"]+=1
        again["decision"][0]["repeats"]=3
        cap,=captures([head,end,again])
        stats=cap.summary()
        self.assertEqual(stats["decisions"]["scanConflict"],1)
        self.assertEqual(stats["decisionObservations"]["scanConflict"],4)
        existing,=captures([end,again])
        self.assertFalse(existing.summary()["decisionObservations"])

    def test_deferred_replaces_old_read(self):
        data=sequence()
        offset=32+48+13*4
        struct.pack_into("<I",data,offset,1023|1024|32768)
        r=status.sequence_probe(bytes(data))["sequence"][0]
        self.assertTrue(projected(r)["deferred"])
        struct.pack_into("<I",data,offset,1023|1024|32768|4096)
        with self.assertRaises(ValueError):
            status.sequence_probe(bytes(data))

    def test_gap_and_late_post(self):
        head,end=samples()
        pending=deepcopy(end)
        pending["packet"][0]["postUs"]=0
        cap=Capture(head)
        cap.consume(pending)
        self.assertEqual(cap.summary()["packets"]["pendingPost"],1)
        cap.consume(end)
        self.assertEqual(cap.summary()["packets"]["pendingPost"],0)
        self.assertEqual(len(list(cap.chains())),1)
        late=deepcopy(end)
        late["stepProbe"]["packets"]=2049
        cap.consume(late)
        self.assertEqual(cap.summary()["gaps"]["packet"],2048)
        self.assertFalse(cap.summary()["completeCoverage"])
        with self.assertRaises(ValueError):
            cap.consume(end)
        self.assertFalse(Capture(end).summary()["packets"])
        self.assertFalse(list(captures([dict(candidate="C3")])))

    def test_queued_is_not_returned(self):
        data=common()
        struct.pack_into("<I",data,104480,1)
        struct.pack_into("<8Q14I",data,104488,109,1570,0,0,0,0,0,0,3,2,0,5,0,0,16,0,0,0,0,11,2,0)
        result=status.step_probe(bytes(data))
        self.assertEqual(result["flight"][0]["id"],109)
        self.assertEqual([v["id"] for v in result["packet"]],[91])
        struct.pack_into("<I",data,104480,33)
        with self.assertRaises(ValueError):
            status.step_probe(bytes(data))

    def test_first_packet_slots_visible(self):
        data=common()+bytearray(8*120)
        with self.assertRaises(ValueError):
            status.step_probe(bytes(data))  # v2 cannot use the v3 length
        struct.pack_into("<I",data,0,3)
        struct.pack_into("<I",data,104480,40)
        struct.pack_into("<I",data,57376+56+14*4,40)
        for i in range(40):
            struct.pack_into("<8Q14I",data,104488+120*i,200+i,1570,0,0,0,0,0,0,3,2,0,5,0,0,16,0,0,0,0,11,2,0)
        result=status.step_probe(bytes(data))
        self.assertEqual(result["decision"][0]["queued"],40)
        self.assertEqual([v["id"] for v in result["flight"]],list(range(200,240)))
        for at in (104480,57376+56+14*4):
            bad=data.copy()
            struct.pack_into("<I",bad,at,41)
            with self.assertRaises(ValueError):
                status.step_probe(bytes(bad))

    def test_journal_mutable_and_baseline(self):
        journal=status.TimingJournal()
        clock=dict(generation=7,stampUs=1600,changes=0,samples=0,slots=0,slot=[],change=[],sample=[])
        result=dict(candidate="dev",state="linked",board=dict(boots=3),clockProbe=clock,monitorProbe={},
                    dynamicPowerDisabled=1,
                    stepProbe=status.step_probe(bytes(common())),mtStep=status.cost_probe(bytes(hardware())),
                    sequenceProbe=status.sequence_probe(bytes(sequence())))
        first=journal.sample(result)
        cap=Capture(first)
        self.assertEqual(cap.summary()["dynamicPowerDisabled"],1)
        with self.assertRaises(ValueError):
            cap.consume(dict(first,dynamicPowerDisabled=0))
        self.assertIsNone(first["unobserved"]["packet"])
        self.assertEqual(first["sequence"][0]["sample"],10)
        self.assertIsNone(journal.sample(result))
        clock["generation"]+=1
        result["stepProbe"]["packet"][0]=dict(first["packet"][0],retries=2)
        second=journal.sample(result)
        self.assertEqual(second["packet"][0]["retries"],2)
        self.assertFalse(second["hwPacket"])
        self.assertEqual(second["unobserved"]["decision"],0)
