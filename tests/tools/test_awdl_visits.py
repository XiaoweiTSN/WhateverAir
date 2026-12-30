"""Independently encode visit samples to distinguish completed, missing PAIR, unobserved and cross-generation cases."""
import struct
import unittest

from tools.analysis import diagnostics as status
from tools.analysis.awdl_timeline import Operations,slot_groups


def sample(generation=2):
    wire=bytearray(32+1024*32+2048*40+4096*40)
    struct.pack_into("<8I",wire,0,1,generation,3,2,1,0,0,0)
    # The low 32 bits of the TX time are about to wrap. PM0 and data have independent completion words.
    t=2**32-64
    for i,(stage,point,at) in enumerate(((1,0,0),(5,0,40),(24,3,100))):
        struct.pack_into("<QQIIBBBBBBBB",wire,32+i*32,t+at,1598,2,0,stage,point,161,149,0,1,4,0)
    tx=32+1024*32
    struct.pack_into("<QQQIIHHBBBB",wire,tx,t+5,t+75,1598,2,0x712a23,113,14,14,8,3,35)
    struct.pack_into("<QQQIIHHBBBB",wire,tx+40,t+105,t+125,1598,2,0x720003,114,0,1,3,15,1)
    struct.pack_into("<QQQIIHBBBBBB",wire,tx+2048*40,t+12,t+17,1598,2,0,14,161,4,2,17,15,1)
    return wire


def observation(data,gen=2):
    return dict(state="linked",candidate="test",board=dict(boots=2),
                clockProbe=dict(generation=gen,stampUs=2**32+500,slots=1,changes=0,samples=0,
                    slot=[dict(serial=1,operation=1598,index=0,channel=149,postedUs=2**32-56,
                               endedUs=2**32-20,restoredUs=2**32+40,submittedUs=2**32-64)],
                    change=[],sample=[]),monitorProbe={"IfRate":0,"available":1},
                mtVisit=status.visit_probe(bytes(data)))


def reuse_sample():
    # The logical home channel has returned from 149 to 161. The next visit targets 149, which is still the last programmed channel.
    wire=sample()
    start=2**32-64
    events=[(12,149,161,1,1),(16,149,161,149,149),(32,149,161,149,0),
            (18,149,161,161,149),(14,149,161,161,0),(1,161,149,161,149),
            (30,161,149,1,0),(16,161,149,161,149),(32,161,149,149,0),
            (18,161,149,149,149)]
    struct.pack_into("<I",wire,8,len(events))
    for i,(stage,old,new,value,detail) in enumerate(events):
        struct.pack_into("<QQII8B",wire,32+i*32,start-5+i,0 if i<5 else 1598,
                         2,value,stage,0,old,new,0,0,0,detail)
    return wire


class VisitStatus(unittest.TestCase):
    def test_awdl_mode_and_first_packet(self):
        msg=dict(eventMessage="monitorAWDLDataMode switch to Idle private=redacted",machTimestamp=15)
        self.assertEqual(status.mode_event(msg),dict(machTicks=15,mode="idle"))
        self.assertIsNone(status.mode_event(dict(eventMessage="monitorAWDLDataMode count=1234")))
        ids=dict(boot=1,session=6,lifetime=4)
        cache=[dict(ids,key=15,kind=kind,index=1,atUs=i,flags=0) for i,kind in enumerate(("add","posted"),1)]
        early=dict(boot=1,session=6,event="offSlot",atUs=4,flags=2,blockReason="notIn143")
        r=dict(cacheEdge=cache,decision=[early,dict(early,session=7,atUs=5,event="admission",eligible=2)])
        journal=status.TimingJournal()
        p=dict(ids,pullUs=3,submitUs=0,id=42)
        journal.startup(r,dict(stepProbe=dict(flight=[p])))
        self.assertEqual(r["startup"][0]["blockReason"],"notIn143")
        self.assertNotIn("eligibleUs",r["startup"][0])
        second=dict(packet=[dict(p,submitUs=8)],decision=[dict(early,event="admission",eligible=2,atUs=7)])
        journal.startup(second,{})
        first,=second["startup"]
        self.assertEqual([first[k+"Us"] for k in ("add","posted51","pull","blocked","eligible","submit")],
                         [1,2,3,4,7,8])

    def test_awdl_counters(self):
        record=bytearray(160)
        struct.pack_into("<HBB",record,0,len(record),5,0x12)
        struct.pack_into("<H",record,12,8)
        struct.pack_into("<9Q",record,56,2**32+39,0,23,0,0,2500,1234,8,4)
        self.assertEqual(status.iflist_counters(record,8),dict(rxNonMulticast=2**32+31,
            txNonMulticast=19,rxBytes=2500,txBytes=1234))
        self.assertIsNone(status.iflist_counters(record,9))
        self.assertIsNone(status.iflist_counters(record[:80],8))

    def test_wake_rx2(self):
        # Legacy traces provide no observation. A PM0 TX completion on RX4 cannot tell us whether RX2 holds data.
        row,=Operations().consume(status.TimingJournal().sample(observation(sample())))
        self.assertIsNone(row["wakeRx2Pending"])
        wire=sample()+bytes(4096*8)
        struct.pack_into("<I",wire,0,2)
        struct.pack_into("<I",wire,16,0)
        for value,expected in ((0,None),(1,False),(2,True)):
            struct.pack_into("<QQII8B",wire,96,2**32+75,1598,2,value,10,0,149,161,0,0,0,0)
            row,=Operations().consume(status.TimingJournal().sample(observation(wire)))
            self.assertIs(row["wakeRx2Pending"],expected)
        struct.pack_into("<I",wire,116,3)
        with self.assertRaisesRegex(ValueError,"RX2"):
            observation(wire)

    def test_hold_is_an_observation(self):
        wire=sample()+bytes(4096*8)
        struct.pack_into("<I",wire,0,2)
        struct.pack_into("<I",wire,16,0)
        struct.pack_into("<QQII8B",wire,64,2**32-25,1598,2,220000,33,0,149,161,0,0,0,0)
        row,=Operations().consume(status.TimingJournal().sample(observation(wire)))
        self.assertEqual((row["hold5AtUs"],row["hold5RemainingUs"]),(2**32-25,220000))
        struct.pack_into("<I",wire,84,300001)
        with self.assertRaisesRegex(ValueError,"5 GHz"):
            status.visit_probe(bytes(wire))

    def test_reuse_has_explicit_evidence(self):
        wire=reuse_sample()
        start=2**32-64
        row,=Operations().consume(status.TimingJournal().sample(observation(wire)))
        self.assertEqual((row["oldCh"],row["programmedCh"],row["target"]),(161,149,149))
        self.assertEqual(row["priorReuse"],[dict(atUs=start-3,fromCh=149,toCh=161,programmedCh=149)])
        self.assertEqual(row["reuse"],[dict(atUs=start+3,fromCh=161,toCh=149,programmedCh=149)])
        self.assertEqual(row["moveUs"],start+2)
        self.assertEqual(row["endMoveUs"],start+4)
        self.assertEqual(row["visitUs"],104)
        wire[32+8*32+27]=6   # cross-band switch cannot count as reuse
        with self.assertRaises(ValueError):
            observation(wire)
        # A missing RLM command alone cannot establish reuse in legacy traces, incomplete captures or pending commands.
        older,=Operations().consume(status.TimingJournal().sample(observation(sample())))
        self.assertIsNone(older["programmedCh"])
        self.assertFalse(older["reuse"] or older["priorReuse"])

    def test_slot_denominator(self):
        one,=Operations().consume(status.TimingJournal().sample(observation(sample())))
        stamp=one["beginUs"]
        # Include missing event 41, skipped moves and failed unicast. Pair on the prior logical channel while preserving the programmed channel.
        one.update(oldCh=161,closedUs=stamp+138,unobserved={"rate":1})
        two=dict(one,operation=1599,programmedCh=149,unobserved={"rx":1})
        groups,excluded=slot_groups([one,two,dict(one,beginUs=stamp-1),dict(one,closedUs=None),
                                    dict(one,unobserved={"mark":1})],{0:stamp})
        self.assertEqual(groups,{(0,2,161,161,149,0):[one,two]})
        self.assertEqual(excluded,2)
        self.assertEqual((one["rxHomeInWindow"],one["rxTargetInWindow"]),(1,0))
        self.assertEqual(one["dataFreeUs"],[70])

    def test_wire(self):
        wire=sample()
        frame=observation(wire)["mtVisit"]
        a,b=frame["tx"]
        self.assertEqual((a["token"],a["triesWritten"],a["wcid"],a["status"],a["count"],a["hasPair"]),
                         (113,3,14,1,2595,True))
        self.assertEqual(a["freeUs"]-a["submitUs"],70)
        self.assertEqual((b["kind"],b["hasPair"],b["reportedWcid"]),("PM0",False,0))
        self.assertTrue(frame["rx"][0]["hasTick"])
        self.assertEqual(frame["rx"][0]["hwTick"],0)
        self.assertIsNone(frame["rx"][0]["queuedUs"])
        self.assertEqual(frame["rx"][0]["ring"],2)
        with self.assertRaises(ValueError):
            status.visit_probe(bytes(wire[:-1]))
        wire[32+1024*32+28]^=1   # report an incorrect count field verbatim
        self.assertEqual(observation(wire)["mtVisit"]["tx"][0]["count"],2594)
        wire[32+1024*32+30]^=1   # a completion word must belong to its own token
        with self.assertRaises(ValueError):
            observation(wire)

    def test_ba_action_tx_kind(self):
        # Decode direct BA actions (Kind::Action=9) sent off-channel without counting them as data successes or failures.
        wire=sample()
        tx=32+1024*32
        struct.pack_into("<I",wire,12,3)  # txCount = 3
        # Append a third TX with kind=9 (baAction), token=115, status=0, triesWritten=3, ring=0, flags=1 (done).
        raw_word=(115<<16)|1
        struct.pack_into("<QQQIIHH4B",wire,tx+80,5015,5035,1598,2,raw_word,115,14,14,9,3,1)
        frame=observation(wire)["mtVisit"]
        kinds=[t["kind"] for t in frame["tx"]]
        self.assertEqual(kinds,["data","PM0","baAction"])
        self.assertEqual((frame["tx"][2]["completed"],frame["tx"][2]["status"],frame["tx"][2]["wcid"]),(True,0,14))
        row,=Operations().consume(status.TimingJournal().sample(observation(wire)))
        # Exclude baAction from data ack/miss/dataFreeUs.
        self.assertEqual((row["miss"],row["ack"],row["dataFreeUs"]),(1,0,[70]))
        # Kind 9 cannot carry the PM1 flag (bit 2).
        wire[tx+80+39]|=4
        with self.assertRaises(ValueError):
            observation(wire)

    def test_second_wake(self):
        wire=sample()
        tx=32+1024*32
        t=2**32-64
        struct.pack_into("<I",wire,12,3)
        # First PM0 reads 0x200f for WCID 1. The second uses another token. Missing completions preclude a full duration.
        struct.pack_into("<QQQIIHH4B",wire,tx+40,t+105,t+310,1598,2,0xaf200f,175,1,1,3,15,35)
        for done in (False,True):
            struct.pack_into("<QQQIIHH4B",wire,tx+80,t+335,t+400 if done else 0,
                             1598,2,0xb00001 if done else 0,176,int(done),1,3,15,35 if done else 0)
            e=observation(wire)
            e["clockProbe"]["slot"][0]["restoredUs"]=t+405 if done else None
            sample_row=status.TimingJournal().sample(e)
            replay=Operations()
            row,=replay.consume(sample_row)
            self.assertEqual([(v["token"],v["status"],v["count"]) for v in row["pm0"]],
                             [(175,1,15),(176,0,1) if done else (176,None,None)])
            self.assertEqual((row["switchToPm0Us"],row["pm0ElapsedUs"]),(5,295 if done else None))
            self.assertEqual((row["miss"],row["ack"],row["outstanding"]),(1,0,int(not done)))
            # Ignore earlier overwrites at baseline. Count gaps during monitoring from the second sample onward.
            sample_row["generation"]+=1
            sample_row["unobserved"]["tx"]=1
            gap,=replay.consume(sample_row)
            self.assertIsNone(gap["pm0ElapsedUs"])

    def test_journal(self):
        journal=status.TimingJournal()
        a=sample()
        r=observation(a)
        first=journal.sample(r)
        self.assertIsNone(journal.sample(r))
        ops=Operations()
        row=ops.consume(first)[0]
        self.assertEqual((row["operation"],row["boot"],row["miss"],row["ack"]),(1598,2,1,0))
        self.assertEqual(row["switchToPm0Us"],5)
        self.assertEqual(row["rxHomeInWindow"],1)
        # The same token updates across generations. Identical serials from different boots cannot overwrite earlier records.
        b=sample(3)
        tx=32+1024*32
        rx=tx+2048*40
        struct.pack_into("<II",b,12,3,4100)
        b[tx+80:tx+120]=b[tx:tx+40]
        struct.pack_into("<I",b,tx+80+24,3)
        b[rx:]=b[rx:rx+40]*4096
        for i in range(4096):
            struct.pack_into("<I",b,rx+i*40+24,3)
        entry=journal.sample(observation(b,3))
        self.assertEqual(entry["unobserved"]["rx"],3)
        self.assertEqual(len(entry["tx"]),1)
        self.assertFalse(entry["mark"])
        other=ops.consume(entry)[0]
        self.assertEqual((other["boot"],other["miss"],other["switchToPm0Us"]),(3,1,None))
        self.assertIsNone(other["rxHomeInWindow"])

    def test_watch_starts_with_full_rings(self):
        journal=status.TimingJournal()
        # Monitoring starts after boot, when rings have already overwritten records. Compare deltas between observations only.
        def observe(gen,turn):
            r=observation(sample(gen),gen)
            for source,key,count,capacity in (
                    ("mtVisit","mark","marks",1024),("mtVisit","tx","txCount",2048),
                    ("mtVisit","rx","rxCount",4096),("monitorProbe","rate","samples",16)):
                total=turn*(capacity+3)
                r[source][count]=total
                r[source][key]=[dict(serial=i) for i in range(total-capacity+1,total+1)]
            return journal.sample(r)
        first,second,reset=observe(2,2),observe(3,3),observe(4,1)
        for key in ("mark","tx","rx","rate"):
            self.assertIsNone(first["unobserved"][key])
            self.assertEqual(second["unobserved"][key],3)
            self.assertIsNone(reset["unobserved"][key])
        self.assertEqual(len(first["monitor"]["rate"]),16)
        self.assertEqual(len(reset["rx"]),4096)

    def test_bundled_reader_first_snapshot(self):
        # Legacy standalone check.py includes earlier cumulative overwrites in the first row. Exclude those from replay gaps.
        entry=status.TimingJournal().sample(observation(sample()))
        entry["unobserved"].update(mark=14,tx=11,rx=25,rate=50)
        ops=Operations()
        self.assertFalse(ops.consume(entry)[0]["unobserved"])
        entry["generation"]+=1
        entry["unobserved"]["slot"]=0
        self.assertEqual(ops.consume(entry)[0]["unobserved"]["tx"],11)

    def test_restart_and_replay(self):
        # Two independent runs on boot 2 can have identical visit IDs and publication generations.
        first=status.TimingJournal().sample(observation(sample()))
        second=status.TimingJournal().sample(observation(sample()))
        second["stampUs"]+=2000000
        second["slot"][0].update(serial=9,index=8,channel=6)
        ops=Operations()
        self.assertEqual(ops.consume(first)[0]["index"],0)
        row=ops.consume(second)[0]
        self.assertEqual((row["index"],len(row["windows"])),(8,1))

    def test_direct_rxd_evidence(self):
        wire=sample()+bytes(4096*8)
        wire[0]=2
        at=32+1024*32+2048*40+40
        struct.pack_into("<HH4B",wire,at,4095,1328,0x2a,2,0,0)
        row=status.visit_probe(bytes(wire))["rx"][0]
        self.assertEqual((row["sn"],row["rxPhy"],row["rxWidthMHz"],row["rxStreams"],row["ampdu"]),
                         (4095,"VHT",80,2,True))
        wire[at+4]=wire[at+5]=0
        row=status.visit_probe(bytes(wire))["rx"][0]
        self.assertIsNone(row["rxWidthMHz"])
        self.assertIsNone(row["ampdu"])
        wire[at+5]=3
        with self.assertRaises(ValueError):
            status.visit_probe(bytes(wire))

    def test_late_completion(self):
        wire=sample()
        tx=32+1024*32
        pending=bytearray(wire)
        struct.pack_into("<Q",pending,tx+8,0)
        struct.pack_into("<I",pending,tx+28,0)
        struct.pack_into("<H",pending,tx+34,0)
        pending[tx+39]=0
        journal=status.TimingJournal()
        first=journal.sample(observation(pending))
        self.assertIsNone(first["tx"][0]["status"])
        ops=Operations()
        row=ops.consume(first)[0]
        self.assertEqual((row["miss"],row["outstanding"]),(0,1))
        entry=journal.sample(observation(wire,3))
        self.assertEqual(len(entry["tx"]),1)
        row=ops.consume(entry)[0]
        self.assertEqual((row["miss"],row["outstanding"]),(1,0))

    def test_monitor(self):
        base=4*(8+10+9*27+1)
        data=bytearray(base+24+16*40)
        struct.pack_into("<8I",data,0,2,9,88,0,1,1,0,0)
        struct.pack_into("<3Q",data,base,2**32+11,0,390000000)
        struct.pack_into("<4QII",data,base+24,88,2**32+11,0,390000000,1,4)
        m=status.monitor_probe(bytes(data))
        self.assertEqual((m["IfRate"],m["IfTrRate"],m["rate"][0]["IfRatMax"]),(2**32+11,0,390000000))
        data[16]=0
        with self.assertRaises(ValueError):
            status.monitor_probe(bytes(data))
        data[base:base+24]=bytes(24)
        self.assertIsNone(status.monitor_probe(bytes(data))["IfRate"])

    def test_old_binaries_and_time_wrap(self):
        n=8+16*25+32*15+64*36
        wire=bytearray(4*n)
        struct.pack_into("<8I",wire,0,3,1,0,1,1,0,1,0)
        offset=4*(8+16*25+32*15)
        struct.pack_into("<I",wire,offset,0xfffffff0)
        struct.pack_into("<5I",wire,offset+25*4,3,0xfffffff9,0,5,7)
        row=status.clock_probe(bytes(wire))["slot"][0]
        self.assertEqual(row["done41Us"],2**32)
        self.assertEqual(row["call43Us"],2**32+5)
        self.assertIsNone(row["endedUs"])  # a call does not prove system acceptance
        self.assertEqual(status.clock_probe(struct.pack("<I",1)+bytes(4*(n-64*11-1)))["version"],1)

    def test_open_channel_width(self):
        base=4*(8+16*25+32*15)
        wire=bytearray(base+4*64*38)
        struct.pack_into("<8I",wire,0,4,1,0,1,1,0,1,0)
        struct.pack_into("<3I",wire,base+5*4,149,0,1<<status.WINDOW_FLAGS.index("open"))
        struct.pack_into("<2I",wire,base+36*4,155,80)
        row=status.clock_probe(bytes(wire))["slot"][0]
        self.assertEqual((row["channel"],row["center"],row["widthMHz"]),(149,155,80))
        wire[base+37*4]=0
        with self.assertRaises(ValueError):
            status.clock_probe(bytes(wire))
