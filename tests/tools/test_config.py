import unittest
from tools.analysis import diagnostics as status
from tools.vendors.mediatek import wifi


class BuildSelection(unittest.TestCase):
    def test_two_configurations(self):
        common = wifi.flags(False)
        self.assertTrue({"-DWA_AWDL", "-DWA_HE80", "-DWA_RUNTIME_MSI"}.issubset(common))
        self.assertFalse(any("PROBE" in x for x in common))
        self.assertEqual(wifi.flags(True), common+["-DWA_EVENT_PROBE", "-DWA_BA_PROBE"])
        self.assertNotEqual(status.input_key("a"*64, False), status.input_key("a"*64, True))


class Sampling(unittest.TestCase):
    def test_power_build_separates_samples(self):
        watch=status.Intervals()
        for n,disabled in enumerate((0,0,1,1),1):
            result=dict(mode="slices",candidate="a"*12,state="linked",dynamicPowerDisabled=disabled,
                        board=dict(boots=1,generation=n),front=dict(channel=1,session=2),traffic={})
            interval=watch.sample(result,n*1000)
            if n%2:
                self.assertIsNone(interval)
            else:
                self.assertEqual(interval["dynamicPowerDisabled"],disabled)

    def test_slice_intervals(self):
        watch = status.Intervals()
        for n in (1, 2):
            result = dict(mode="slices", candidate="a"*12, state="linked",
                          board=dict(boots=1, generation=n), front=dict(channel=1, session=2), traffic={},
                          scanProbe=dict(started=3*n, wakeOk=2*n, intervals=n, txIntervals=n, homeTx=5*n,
                                         homeRx=n, minHomeUs=30200, awayMaxUs=149000, awayUnder512=n))
            interval = watch.sample(result, n*1000)
        self.assertEqual(interval["scanProbe"], dict(started=3, wakeOk=2, intervals=1, txIntervals=1,
                                                     homeTx=5, homeRx=1, awayUnder512=1))

    def test_aggregation_intervals(self):
        watch = status.Intervals()
        for n in (1, 2):
            result = dict(mode="ht20", candidate="a"*12, state="linked", traffic={},
                          front=dict(channel=1, session=3),
                          board=dict(boots=1, generation=n, wmm=1, htMcs=255, txBa=3-n, rxBa=1,
                                     txRequest=1, txEligible=5*n, rxAmpdu=4*n, rxDetails=6*n))
            interval = watch.sample(result, n*1000)
        self.assertEqual(interval["board"], dict(txRequest=0, txEligible=5, rxAmpdu=4, rxDetails=6))
        self.assertEqual(interval["levels"], dict(wmm=1, htMcs=255, txBa=1, rxBa=1))

    def test_ba_probe_intervals(self):
        watch = status.Intervals()
        def value(n, session=3, boot=1):
            return dict(mode="ht20", candidate="a"*12, state="linked", traffic={},
                        front=dict(channel=161, session=session),
                        board=dict(boots=boot, generation=n),
                        baProbe=dict(singles=4*n, responses=n, unmatched=n-1, txMask=1,
                                     lastWaitUs=200-n, lastTid=4-n),
                        mtBaProbe=dict(actions=20+n, responses=8+n, lastChannel=161, lastSize=40-n))

        first, second = value(1), value(2)
        # Only the RX page shows a reply. Preserve this observation even if protocol counters stay unchanged.
        second["baProbe"] = first["baProbe"]
        self.assertNotEqual(status.key(first), status.key(second))
        self.assertIsNone(watch.sample(first, 1000))
        raw = watch.sample(second, 2000)
        self.assertEqual(raw["baProbe"], dict(singles=0, responses=0, unmatched=0))
        self.assertEqual(raw["mtBaProbe"], dict(actions=1, responses=1))
        self.assertIsNone(watch.sample(second, 2100))
        update = watch.sample(value(3), 3000)
        self.assertEqual(update["baProbe"], dict(singles=8, responses=2, unmatched=2))
        self.assertEqual(update["levels"]["txMask"], 1)
        self.assertIsNone(watch.sample(value(4, session=4), 4000))
        self.assertIsNone(watch.sample(value(5, session=4, boot=2), 5000))

    def test_runtime_intervals(self):
        # Join complete property snapshots within one boot and connection. Discard stale generations and counter rollbacks.
        watch = status.Intervals()
        def sample(generation, edges=1, count=5, session=9, boot=3, now=1000, **extra):
            result = dict(mode="msi", candidate="a"*12, state="linked", secret="must not be logged",
                          board=dict(boots=boot, receive=count, generation=generation),
                          hardware=dict(irqActive=1, irqEdges=edges, irqNoEdge=edges // 2,
                                        pending=6, received=count*2, returned=count+2),
                          traffic=dict(busy=1, paused=0, depth=11, dequeued=count, accepted=count+3),
                          queueProbe=dict(txWaitSamples=count, txWaitUnder1=2, txWaitSlow=count-2,
                                          txWaitMaxUs=600000),
                          front=dict(channel=161, session=session, btProfiles=count, btNss=count*2,
                                     btActive=count*3, btChain=count*4, btExtended=count*5),
                          wakeProbe=dict(runs=count, timedRx=2, samples=count, slow=1, under100=count-1, maxUs=4202))
            return watch.sample(dict(result, **extra), now)
        self.assertIsNone(sample(1, mode=None))
        self.assertIsNone(sample(1, state="updating"))
        self.assertIsNone(sample(1))
        self.assertIsNone(sample(1, now=1470))
        t = sample(2, edges=4, count=8, now=2075)
        self.assertEqual((t["elapsedMs"], t["channel"], t["mode"], t["session"]), (1075, 161, "msi", 9))
        self.assertEqual(t["hardware"]["irqEdges"], 3)
        self.assertEqual(t["hardware"]["received"], 6)
        self.assertEqual(t["hardware"]["returned"], 3)
        self.assertNotIn("pending", t["hardware"])
        self.assertEqual(t["levels"]["pending"], 6)
        self.assertEqual(t["traffic"]["accepted"], 3)
        self.assertEqual(t["traffic"]["dequeued"], 3)
        self.assertEqual([t["front"][name] for name in
                          ("btProfiles", "btNss", "btActive", "btChain", "btExtended")],
                         [3, 6, 9, 12, 15])
        self.assertEqual(t["wakeProbe"]["under100"], 3)
        self.assertNotIn("maxUs", t["wakeProbe"])
        self.assertEqual(t["queueProbe"], dict(txWaitSamples=3, txWaitUnder1=0, txWaitSlow=3))
        self.assertNotIn("must not be logged", str(t))
        self.assertIsNone(sample(3, session=10, now=3000))
        self.assertIsNone(sample(4, session=10, boot=4, now=4000))
        self.assertIsNone(sample(5, edges=0, session=10, boot=4, now=5000))
        self.assertEqual(sample(6, edges=9, session=10, boot=4, now=6000)["hardware"]["irqEdges"], 9)
        self.assertIsNone(sample(7, edges=12, session=10, boot=4, now=6400, state="updating"))
        self.assertEqual(sample(8, edges=14, session=10, boot=4, now=6500)["hardware"]["irqEdges"], 5)
        self.assertIsNone(sample(9, edges=15, session=10, boot=4, now=7600, state="off"))
        self.assertIsNone(sample(10, edges=17, session=10, boot=4, now=8600))
        self.assertIsNone(sample(2, edges=29, session=10, boot=4, now=9600))
        self.assertEqual(sample(3, edges=30, session=10, boot=4, now=9900)["hardware"]["irqEdges"], 1)
