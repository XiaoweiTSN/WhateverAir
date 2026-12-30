"""Build return markers, out-of-order echoes and Darwin socket replies independently without accessing hardware."""
import json
from pathlib import Path
import socket
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tools.analysis import diagnostics as status, awdl_echo as echo, awdl_latency as latency


def sample(total):
    raw=bytearray(16+256*48)
    struct.pack_into("<4I",raw,0,1,6,total,0)
    for n in range(max(total-256,0),total):
        struct.pack_into("<4Q3H2BI2BH",raw,16+n%256*48,3,(47<<16)+n+1,
                         250+n,260+n,0,0,0,1,0,0,0,255,0)
    return raw


def response():
    raw=sample(5)
    for i,(first,at,sn,stage,flags) in enumerate([
        (200,300,0,1,0),(330,1000,0,2,2),(980,1500,0,3,14),
        (0,101530,0,4,56),(101520,101900,0,5,0)]):
        rx=stage==3
        struct.pack_into("<4Q3H2BI2BH",raw,16+i*48,3,(47<<16)+1,
                         first,at,sn,4095 if rx else 0,4095 if rx else 0,stage,flags,
                         0,int(rx),2 if rx else 255,0)
    return status.echo_probe(bytes(raw))["echo"]


def probe():
    return dict(candidate="abc",capture=4,boot=2,run=47,seq=1,startUs=150,kernelUs=101850,
                rttUs=101700,offsetUs=83000,burst=2,extra=False)


class Latency(unittest.TestCase):
    def test_record_is_private_and_exclusive(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"echo.jsonl"
            with echo.open_record(path) as out:
                print("{}",file=out)
            self.assertEqual(path.stat().st_mode&0o777,0o600)
            with self.assertRaises(FileExistsError):
                echo.open_record(path)
            self.assertEqual(path.read_text(),"{}\n")

    def test_ring_order_and_missing(self):
        journal=status.TimingJournal()
        def update(n):
            return journal.sample(dict(candidate="a",state="linked",board=dict(boots=1),
                clockProbe=dict(generation=n,stampUs=n,changes=0,change=[],samples=0,
                                sample=[],slots=0,slot=[]),monitorProbe={},
                echoProbe=status.echo_probe(bytes(sample(n)))))
        self.assertIsNone(update(1)["unobserved"]["echo"])
        self.assertEqual([r["seq"] for r in update(3)["echo"]],[2,3])
        later=update(260)
        self.assertEqual(later["unobserved"]["echo"],1)
        self.assertEqual([r["serial"] for r in later["echo"]],list(range(5,261)))
        self.assertEqual(update(261)["echo"][0]["seq"],261)

    def test_station_echo_without_discovery(self):
        raw=sample(1)+struct.pack("<Q",2100000)
        struct.pack_into("<I",raw,0,2)
        state=dict(candidate="sta",state="linked",leaseMatchesAddress=True,echoProbe=status.echo_probe(bytes(raw)),
                   board=dict(boots=1,ends=0,failures=0),front=dict(session=5,recoveries=0),hardware=dict(errors=0))
        journal=status.TimingJournal()
        event=journal.sample(state)
        self.assertEqual((event["stampUs"],event["echo"][0]["seq"]),(2100000,1))
        self.assertNotIn("slot",event)
        self.assertIsNone(journal.sample(state))
        with TemporaryDirectory() as tmp,patch.object(echo,"now",return_value=2150000):
            d=Path(tmp)
            (d/"observation.json").write_text(json.dumps(state))
            self.assertEqual(echo.latest(d,"sta"),(1,5,0))

    def test_invalid(self):
        # Invalid phase, fabricated time, out-of-range SN, missing measurement ID, invalid tick or truncated snapshot.
        for off,fmt,value in [(38,"B",6),(16,"Q",999),(32,"H",4096),(8,"Q",4),
                              (40,"I",7),(44,"B",1),(46,"H",1),(39,"B",255)]:
            raw=sample(1)
            struct.pack_into("<"+fmt,raw,16+off,value)
            with self.assertRaises(ValueError):
                status.echo_probe(bytes(raw))
        with self.assertRaises(ValueError):
            status.echo_probe(bytes(sample(1)[:-1]))

    def test_join(self):
        events=response()
        r=latency.pair(probe(),events)
        self.assertEqual((r["state"],r["result"],r["source"],r["hwTick"]),
                         ("paired","confirmed","mapped",0))
        self.assertTrue(r["held"] and r["retry"] and r["expired"] and r["moreData"])
        # Calibrated RX time may precede local TX_FREE. Kernel socket time may precede the input return.
        self.assertEqual((r["submitToRxUs"],r["txReturnUs"],r["rxToObserveUs"],
                          r["reorderUs"],r["inputUs"]),(650,670,520,100020,380))
        self.assertEqual(latency.pair(probe(),events[1:])["state"],"incomplete")
        self.assertEqual(latency.pair(probe(),events[:2]+events[3:])["state"],"incomplete")
        self.assertEqual(latency.pair(probe(),events+events[:1])["state"],"ambiguous")
        events[2]["owner"]+=1
        self.assertEqual(latency.pair(probe(),events)["state"],"ambiguous")

    def test_capture_and_boot(self):
        item=dict(candidate="abc",capture=4,boots=2,unobserved={},echo=response(),
                  decision=[dict(boot=2,scan=7,event="scanQueued",atUs=500),
                            dict(boot=2,scan=7,event="scanEnd",atUs=600)],
                  rx=[dict(boot=2,takeUs=580,hasTick=True,hwTick=2**32-400,timSet=True),
                      dict(boot=2,takeUs=610,hasTick=False,hwTick=0,timSet=None),
                      dict(boot=1,takeUs=610,hasTick=True,hwTick=123,timSet=False)],
                  command=[dict(ok=1,kind="powerOn",operation=0,boot=2,doneUs=140)],
                  mark=[dict(stage="broadcast",point="mark",operation=0,boot=2,atUs=99200,value=161)])
        with TemporaryDirectory() as tmp:
            d=Path(tmp)
            (d/"timing.jsonl").write_text(json.dumps(item)+"\n")
            (d/"operations.jsonl").touch()
            p=probe()
            extra=dict(p,seq=9,extra=True,startUs=100000,rttUs=2000,kernelUs=102000)
            r=latency.analyze(d,[p,extra])["packets"][0]
            self.assertEqual((r["afterExtraUs"],r["vsExtraReplyUs"],r["afterBroadcastUs"],
                              r["lastPowerCommand"]),(1850,-150,2650,"powerOn"))
            self.assertEqual([(e["timSet"],e["rxMinusBeaconTickUs"]) for e in r["beacons"]],
                             [(True,400),(None,None)])
            self.assertEqual(r["duringScan"],[7])
            for k,v in (("candidate","b"),("capture",5),("boot",1),("run",42),("seq",2)):
                other=latency.analyze(d,[dict(p,**{k:v})])["packets"][0]
                self.assertEqual(other["state"],"incomplete")
            with self.assertRaises(ValueError):
                latency.analyze(d,[p,p])

    def test_visit_receive_clock(self):
        # Ticks wrap to zero. Reordering occurs after dequeue and before the common layer returns. Delivery can follow return.
        base=dict(candidate="abc",capture=4,boots=2,unobserved={})
        req=dict(boot=2,operation=9,event="request",channel=149,atUs=800,slotEndUs=26000)
        pm=dict(boot=2,operation=9,submitUs=900,freeUs=1700,completed=True,hasPair=True,
                status=0,wcid=7,reportedWcid=7)
        op=dict(candidate="abc",capture=4,boot=2,operation=9,home=161,target=149,
                windows=[dict(postedUs=3000,endedUs=12000)],pm1=[pm],pm0=[{}],
                drainUs=12100,emptyUs=12100,restoredUs=24000)
        frame=dict(boot=2,operation=9,kind="apData",channel=161,bss=0,wcid=7,addressType=1,
                   hasTick=True,hwTick=0,ring=2,takeUs=1450,dispatchUs=1502,retry=True)
        with TemporaryDirectory() as tmp:
            d=Path(tmp)
            def packet(*frames,last=op):
                records=(base,dict(base,decision=[req],rx=frames),dict(base,echo=response()))
                (d/"timing.jsonl").write_text("".join(json.dumps(x)+"\n" for x in records))
                (d/"operations.jsonl").write_text(json.dumps(op)+"\n"+json.dumps(last)+"\n")
                return latency.analyze(d,[probe()])["packets"][0]
            self.assertEqual(packet(frame)["visitRx"],dict(operation=9,takeUs=1450,dispatchUs=1502,
                                                            pm1SubmitUs=900,pm1FreeUs=1700))
            self.assertNotIn("visitRx",packet(frame,frame))
            self.assertEqual(packet(frame,dict(frame,boot=1)),packet(frame))
            for key,value in (("operation",8),("boot",1),("hwTick",1),("ring",4),("hasTick",False),
                              ("channel",149),("wcid",19),("bss",1),("addressType",2),("retry",False),
                              ("takeUs",1501),("dispatchUs",1499)):
                self.assertNotIn("visitRx",packet(dict(frame,**{key:value})),key)
            for key,value in (("operation",8),("boot",1),("reportedWcid",8),("hasPair",False),
                              ("status",1),("freeUs",3300)):
                self.assertNotIn("visitRx",packet(frame,last=dict(op,pm1=[dict(pm,**{key:value})])),key)
            self.assertNotIn("visitRx",packet(frame,last=dict(op,unobserved=dict(rx=1))))

    def test_beacon_evidence(self):
        base=32+1024*32+2048*40
        raw=bytearray(base+4096*48)
        struct.pack_into("<8I",raw,0,3,7,0,0,3,0,0,0)
        for i in range(3):
            struct.pack_into("<QQQIIH6B2H4B",raw,base+i*48,100,104,0,1,4,19,161,0,2,
                             0x51,0,3,65535,0,0,0,255,i)
        self.assertEqual([v["timSet"] for v in status.visit_probe(bytes(raw))["rx"]],[None,False,True])
        for off,bad in [(base+95,3),(base+48+37,0x41),(0,2)]:
            broken=raw.copy()
            broken[off]=bad
            with self.assertRaises(ValueError):
                status.visit_probe(bytes(broken))

    def test_live_gate(self):
        state=dict(candidate="abc",state="linked",leaseMatchesAddress=True,echoProbe=dict(total=0),
                   board=dict(boots=1,ends=0,failures=0),front=dict(session=5,recoveries=0),
                   hardware=dict(errors=0),discovery=dict(awayPmFailed=0),clockProbe=dict(stampUs=2000000))
        req=dict(event="request",index=2,channel=149,boot=1,atUs=1000001,slotEndUs=1065536)
        row=dict(candidate="abc",capture=2,boots=1,decision=[req])
        with TemporaryDirectory() as tmp,patch.object(echo,"now",return_value=2100000):
            d=Path(tmp)
            (d/"observation.json").write_text(json.dumps(state))
            (d/"timing.jsonl").write_text(json.dumps(row)+"\n"+'{"partial":')
            self.assertEqual(echo.latest(d,"abc"),(1,5,0))
            self.assertEqual(echo.phase(d,True),(("abc",2,1),1000000))
            for change in [dict(candidate="old"),dict(echoProbe=None),dict(state="offline"),
                           dict(clockProbe=dict(stampUs=2100001)),dict(front=dict(recoveries=1))]:
                (d/"observation.json").write_text(json.dumps(dict(state,**change)))
                with self.assertRaises(ValueError):
                    echo.latest(d,"abc")
            with patch.object(echo,"now",return_value=30000000):
                with self.assertRaises(ValueError):
                    echo.phase(d,True)

    def test_visit_wrap(self):
        raw=bytearray(32+1024*32+2048*40+4096*48)
        struct.pack_into("<8I",raw,0,2,1,2,0,0,0,0,0)
        for i,(stage,low) in enumerate([(3,0),(4,17000)]):
            struct.pack_into("<QQII8B",raw,32+i*32,2**32-100+i,9,1,low,stage,0,161,149,0,0,0,1)
        first,last=status.visit_probe(bytes(raw))["mark"]
        self.assertEqual(first["stopUs"],2**32)
        self.assertEqual(last["returnByUs"],2**32+17000)
        op=dict(operation=9,target=149,home=161,pm1=[{}],pm0=[{}],drainUs=11000,emptyUs=11100,
                restoredUs=28010,windows=[dict(postedUs=100,endedUs=10000)])
        rq=dict(atUs=10,channel=149,slotEndUs=30000,scan=1)
        self.assertIsNone(latency.visit(op,rq,[],{}))
        v=latency.visit(op,rq,[],dict(stopUs=10000,returnByUs=27000))
        self.assertEqual((v["wakeLagUs"],v["drainUs"],v["overUs"]),(1000,100,1010))
        self.assertIsNone(v["pm0ElapsedUs"])
        op["pm0ElapsedUs"]=3937
        w=latency.visit(op,rq,[],dict(stopUs=10000,returnByUs=27000))
        summary,=latency.summarize_visits([dict(row,candidate="abc") for row in (v,w)])
        self.assertEqual((summary["pm0ElapsedUs"]["n"],summary["pm0ElapsedUs"]["max"]),(1,3937))

    def test_scan_release_after_terminal(self):
        # The last slice notifies the system before the wake acknowledgment. The echo enters between them after the scan ID is cleared.
        start=dict(scan=7,scanOp=19,boot=2,session=9,scanFlags=2,awayMs=110,
                   atUs=40,event="scanSubmitted")
        def chain():
            return [dict(boot=2,operation=0,session=9,serial=j+31,scan=7 if j<4 else 0,
                         event=event,atUs=at,state=int(j in (1,5)))
                    for j,(event,at) in enumerate(zip(
                        ("syncStart","syncEnd","draining","drained","wake","served"),
                        (41,60,60,65,190,310)))]
        base=dict(candidate="abc",capture=4,boots=2,unobserved={})
        terminal=dict(event="scanEnd",atUs=140,boot=2,scan=7)
        with TemporaryDirectory() as tmp:
            d=Path(tmp)
            def analyze(gs):
                records=(base,dict(base,decision=[start,terminal],guard=gs[:4]),
                         dict(base,guard=gs[4:],echo=response()))
                (d/"timing.jsonl").write_text("".join(json.dumps(x)+"\n" for x in records))
                return latency.analyze(d,[probe()])
            out=analyze(chain())
            self.assertEqual(out["scanSubmitted"],1)
            s,=out["scanSlices"]
            self.assertEqual((s["toDrainedUs"],s["drainedToWakeUs"],s["wakeToServeUs"],s["holdUs"]),
                             (25,125,120,270))
            p,=out["packets"]
            self.assertEqual((p["duringScan"],p["scanOps"],p["scanBeforeSubmitUs"]),([],[19],160))
            for field,value in (("boot",3),("session",7),("scan",8),("operation",9),("serial",99),
                                ("atUs",50),("state",0)):
                gs=chain()
                gs[-1][field]=value
                bad=analyze(gs)
                self.assertEqual((bad["scanSlices"],bad["packets"][0]["scanOps"]),([],[]))
                self.assertNotIn("scanBeforeSubmitUs",bad["packets"][0])
        gs=chain()
        for g in gs:
            g["scan"]=7
        self.assertEqual(len(list(latency.scan_slices([start],gs))),1)
        # A later slice cannot supply a missing return.
        nxt=dict(start,atUs=180,scanOp=20)
        self.assertEqual(list(latency.scan_slices([start,nxt],gs)),[])
        self.assertEqual(list(latency.scan_slices([start],gs[:-1])),[])

    def test_home_service(self):
        row=dict(boot=2,operation=11,kind="PM0",ring=4,completed=True,rawWord=3<<16,
                 submitUs=330,emptyPollUs=460,edgeUs=770,pollUs=800,takeUs=900,handledUs=952,
                 token=3,wcid=9,reportedWcid=9,channel=161,status=0,count=0)
        op=dict(home=161,pm0=[dict(row,freeUs=900)])
        path,=latency.wake_path(op,[row])
        self.assertEqual((path["submitToLastEmptyUs"],path["submitToEdgeUs"],path["edgeToPollUs"],
                          path["pollToTakeUs"],path["takeToHandledUs"]),(130,440,30,100,52))
        for key in ("token","operation","boot","rawWord","takeUs","reportedWcid","channel"):
            self.assertIsNone(latency.wake_path(op,[dict(row,**{key:row[key]+1})]),key)
        self.assertIsNone(latency.wake_path(op,[row,row]))
        self.assertIsNone(latency.wake_path(dict(op,unobserved={"tx":1}),[row]))
        # The initial edge predates this submission. The gap between tasks cannot measure IRQ latency for this packet.
        path,=latency.wake_path(op,[dict(row,edgeUs=290,emptyPollUs=200)])
        self.assertNotIn("submitToEdgeUs",path)
        self.assertNotIn("submitToLastEmptyUs",path)
        part=dict(boot=2,scanOp=11,issueUs=35,queuedUs=36,takeUs=180,matchedUs=185,drainedUs=230,
                  pathUs=260,channelUs=270,readyUs=280,returnedUs=980,home=161,count=1,first=11,second=0,
                  requestedMs=20,active=1,dwell=0,minimum=0,timeout=0,restMs=45,ring=4,pollUs=176,edgeUs=0)
        s=dict(scanOp=11,servedUs=980,submittedUs=5,toDrainedUs=30)
        wake=dict(row,kind="scanWake")
        device=latency.scan_path(s,[part],[wake])
        self.assertEqual(device["durationUs"]["waitForDone"],144)
        self.assertEqual(device["durationUs"]["wake"],570)
        self.assertEqual(sum(device["durationUs"].values())+device["beforeIssueUs"],975)
        for field,bad in (("scanOp",10),("readyUs",340),("returnedUs",981),("drainedUs",0)):
            self.assertIsNone(latency.scan_path(s,[dict(part,**{field:bad})],[wake]))
        self.assertIsNone(latency.scan_path(s,[part],[row]))

    def test_home_coverage_and_matching(self):
        # A later row can complete a serial present at baseline. Older boots and simultaneous packets with other SNs cannot claim that reply.
        base=dict(candidate="abc",capture=4,boots=2,unobserved={},mtStep=dict(homeRxs=1,homeTxs=1))
        r=dict(boot=2,serial=2,run=47,seq=1,ring=2,hwTick=0,sn=0,edgeUs=1200,pollUs=1300,
               takeUs=1400,retry=True,reject=None)
        b=dict(boot=2,serial=2,operation=0,kind="announcement",channel=161,submitUs=540,takeUs=0)
        with TemporaryDirectory() as tmp:
            d=Path(tmp)
            def read(*extra):
                records=(dict(base,homeRx=[dict(r,serial=1)]),
                         dict(base,homeRx=[r,*extra],homeTx=[b],echo=response()),
                         dict(base,homeTx=[dict(b,takeUs=572)]))
                (d/"timing.jsonl").write_text("".join(json.dumps(x)+"\n" for x in records))
                return latency.analyze(d,[probe()])
            result=read(dict(r,serial=3,boot=1),dict(r,serial=4,reject="permission"))
            self.assertEqual(result["homeRows"],dict(homeRx=3,homeTx=1,scanPart=0))
            p,=result["packets"]
            self.assertEqual(p["rxService"]["edgeToPollUs"],100)
            self.assertEqual(p["announcementTakeUs"],572)
            self.assertEqual(result["rejected"][0]["reject"],"permission")
            self.assertNotIn("rxService",read(dict(r,serial=3))["packets"][0])
            for k,v in dict(sn=2,takeUs=1501,hwTick=12,ring=0).items():
                self.assertIn("rxService",read(dict(r,serial=3,**{k:v}))["packets"][0],k)

    def test_home_tx_without_reply(self):
        base=dict(candidate="abc",capture=4,boots=2,unobserved={},mtStep=dict(homeTxs=0))
        w=dict(boot=2,serial=1,run=47,seq=1,ring=4,kind="echo",wcid=1,reportedWcid=1,token=702,
               channel=161,submitUs=330,edgeUs=790,pollUs=900,takeUs=952,handledUs=1000,
               count=2,triesWritten=15,status=0)
        with TemporaryDirectory() as tmp:
            d=Path(tmp)
            def observe(*tx,ev=None):
                update=dict(base,homeTx=tx,echo=ev if ev is not None else response()[:2])
                (d/"timing.jsonl").write_text(json.dumps(base)+"\n"+json.dumps(update)+"\n")
                return latency.analyze(d,[probe()])["packets"][0]
            # Check submission and dequeue independently of receiving a reply. Exclude mismatched IDs, reused IDs across boots and duplicate completions.
            item=observe(w)
            self.assertEqual(item["state"],"incomplete")
            self.assertEqual(item["txService"]["submitToTakeUs"],622)
            self.assertEqual(item["txService"]["count"],2)
            for k in ("boot","run","seq","submitUs","handledUs","status"):
                self.assertNotIn("txService",observe(dict(w,**{k:w[k]+1})),k)
            self.assertNotIn("txService",observe(w,dict(w,serial=2)))
            self.assertNotIn("txService",observe(w,ev=response()[:2]+response()[1:2]))
            self.assertIn("txService",observe(w,ev=response()))

    def test_wake_pages(self):
        base=dict(candidate="abc",capture=4,boots=2,unobserved={})
        tx=dict(boot=2,serial=1,run=47,seq=1,ring=4,kind="echo",wcid=1,reportedWcid=1,token=702,
                channel=161,submitUs=330,edgeUs=790,pollUs=900,takeUs=952,handledUs=1000,
                count=2,triesWritten=15,status=0)
        wake=dict(tx,serial=2,operation=37,kind="PM0",token=900,completed=True,takeUs=1200,
                  rx2=dict(atReceipt=3,atSubmit=0,pagesBefore=0xffffffff,peakBeforeReceipt=2,samePollPeak=1))
        context=dict(emptyCheckUs=810,previousDataUs=1080,previousTick=0xfffffff0,pagesBefore=0)
        rx=dict(boot=2,serial=1,run=47,seq=1,ring=2,wcid=1,channel=161,hwTick=0,sn=0,edgeUs=1200,
                pollUs=1300,takeUs=1400,retry=True,reject=None,context=context)
        with TemporaryDirectory() as tmp:
            d=Path(tmp)
            def read(row,*power,ev=None):
                update=dict(base,homeRx=[row],homeTx=[tx,*power],echo=response() if ev is None else ev)
                (d/"timing.jsonl").write_text(json.dumps(base)+"\n"+json.dumps(update)+"\n")
                return latency.analyze(d,[probe()])["packets"][0]
            path=read(rx,wake)["rxService"]
            self.assertEqual(path["previousTickDelta"],16)
            self.assertEqual(path["emptyToTakeUs"],590)
            self.assertEqual(path["wakePage"]["receiptToTakeUs"],200)
            self.assertTrue(path["wakePage"]["beforeReceipt"])
            self.assertFalse(path["wakePage"]["samePoll"])
            same=read(dict(rx,context=dict(context,pagesBefore=1)),wake)
            self.assertFalse(same["rxService"]["wakePage"]["beforeReceipt"])
            for key,value in dict(boot=1,channel=149,wcid=5,takeUs=1401,completed=False).items():
                self.assertNotIn("wakePage",read(rx,dict(wake,**{key:value}))["rxService"])
            self.assertNotIn("wakePage",read(rx,wake,dict(wake,serial=3))["rxService"])
            lost=dict(rx,reject="permission")
            p=read(lost,wake,ev=response()[:2])
            self.assertEqual(p["state"],"incomplete")
            self.assertNotIn("rxService",p)
            self.assertEqual(p["rxRejected"][0]["wakePage"]["token"],900)
            for key,value in dict(boot=1,channel=149,wcid=5,takeUs=320,seq=3,run=0).items():
                self.assertNotIn("rxRejected",read(dict(lost,**{key:value}),wake))
            self.assertNotIn("rxRejected",read(lost,wake,ev=response()[1:]))
            self.assertNotIn("rxRejected",read(lost,wake,ev=response()+response()[:1]))

    def test_wake_snapshot(self):
        raw=bytearray(91712)
        struct.pack_into("<I",raw,0,7)
        struct.pack_into("<4I",raw,57392,0,1,1,0)
        struct.pack_into("<7Q3I2H8B",raw,62016,37,200,180,250,280,300,310,2,5<<16,30,5,1,2,4,1,15,1,1,161,0)
        struct.pack_into("<7Q2I4H8B",raw,72256,47<<16|1,37,0,180,250,280,320,2,0,3585,3585,
                         1,1462,2,161,0,0,1,3,43,2)
        struct.pack_into("<2QI4BI2BH",raw,82496,230,220,4,0,3,3,0,2,2,2,1)
        struct.pack_into("<3Q3Ib3B",raw,86592,180,130,140,0,2,0,-43,1,0,0)
        cost=status.cost_probe(bytes(raw))
        self.assertEqual(cost["homeTx"][0]["rx2"]["peakBeforeReceipt"],2)
        self.assertEqual(cost["homeRx"][0]["context"]["previousTick"],0)
        self.assertEqual(cost["homeRx"][0]["seq"],1)
        old=raw[:82496]
        old[0]=6
        self.assertNotIn("rx2",status.cost_probe(bytes(old))["homeTx"][0])
        wide=raw.copy()
        struct.pack_into("<2QI4BI2BH",wide,82496,230,220,130,0,128,128,0,2,128,128,1)
        self.assertEqual(status.cost_probe(bytes(wide))["homeTx"][0]["rx2"]["peak"],128)
        for pos,bad in [(82496+21,129),(82496+28,4),(82496+29,3),(86592,321),(86592+16,322)]:
            damaged=raw.copy()
            struct.pack_into("<I" if pos>=86592 else "B",damaged,pos,bad)
            with self.assertRaises(ValueError):
                status.cost_probe(bytes(damaged))

    def test_sleep_peak(self):
        raw=bytearray(51240)
        struct.pack_into("<8I",raw,0,3,7,1,0,0,0,1,3)
        struct.pack_into("<6Q4I8B",raw,32,71,100,105,10130,10150,10000,3,2,0,2,40,1,9,4,0,0,0,0)
        self.assertNotIn("maxSleepUs",status.cost_probe(bytes(raw))["command"][0])
        raw[0]=4
        for max_us in (8881,10):
            struct.pack_into("<H",raw,94,max_us)
            if max_us==10:
                with self.assertRaises(ValueError):
                    status.cost_probe(bytes(raw))
            else:
                cmd=status.cost_probe(bytes(raw))["command"][0]
                self.assertEqual((cmd["maxSleepUs"],cmd["sleeps"]),(8881,2))

    def test_echo_packets(self):
        frame=echo.message(0x54455354,4096)
        self.assertEqual(frame[8:24],b"WAEcho01TEST\x10\0\xef\xff")
        self.assertEqual(sum(struct.unpack("!704H",frame))%65535,0)
        self.assertEqual(len([i for i in range(10) if echo.pattern(i)[1]]),4)
        class Gateway:
            def __init__(self):
                self.pending=[]
                self.index=8
            def send(self,data):
                self.pending.append(bytes(2)+data[2:])
                return len(data)
            def recvmsg(self,*_):
                meta=[(socket.IPPROTO_IP,20,struct.pack("=HH",0,self.index)),
                      (socket.SOL_SOCKET,4,struct.pack("=Q",1500000))]
                return self.pending.pop(),meta,0,("192.0.2.1",0)
        g=Gateway()
        def packets():
            return list(echo.burst(g,8,"192.0.2.1",47,1,-20000,16000,(1,1)))
        with patch.object(echo,"select",return_value=([g],[],[])),patch.object(echo,"now",return_value=1500):
            result=packets()
            self.assertEqual([r["seq"] for r in result],list(range(9,0,-1)))
            self.assertTrue(result[0]["extra"])
            g.index=7
            with self.assertRaises(ValueError):
                packets()
