"""AWDL field echo comparison. Send marked ICMP probes only to the local Wi-Fi DHCP gateway without changing routes."""
import argparse
import ctypes
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
from select import select
import socket
import struct
import subprocess
import sys
import time


def require(ok,text):
    if not ok:
        raise ValueError(text)


def message(run,seq):
    # Network byte order. Darwin ICMP datagram sockets may rewrite the identifier. Match only by measurement ID and echo sequence.
    body=struct.pack("!8sIHH",b"WAEcho01",run,seq,seq^65535).ljust(1400,b"W")
    data=struct.pack("!BBHHH",8,0,0,os.getpid()&65535,seq)+body
    checksum=sum(w for w, in struct.iter_unpack("!H",data))
    while checksum>>16:
        checksum=(checksum&65535)+(checksum>>16)
    return data[:2]+struct.pack("!H",~checksum&65535)+data[4:]


def gateway(dev):
    def read(*args):
        return subprocess.check_output(args,text=True,stderr=subprocess.DEVNULL).strip()
    ip=ipaddress.IPv4Address(read("/usr/sbin/ipconfig","getoption",dev,"router"))
    require(ip.is_private and not (ip.is_loopback or ip.is_multicast or ip.is_unspecified
                                   or ip.is_link_local or ip.is_reserved),"Local DHCP gateway unavailable")
    route=read("/sbin/route","-n","get","-ifscope",dev,str(ip))
    require(re.search(r"interface:\s+"+re.escape(dev)+r"\b",route),"Gateway is outside the specified interface")
    return str(ip),read("/usr/sbin/ipconfig","getifaddr",dev)


def now():
    return time.clock_gettime_ns(time.CLOCK_UPTIME_RAW)//1000


def latest(directory,candidate):
    state=json.loads((directory/"observation.json").read_text())
    board=state["board"]
    clock=state.get("clockProbe") or state.get("echoProbe") or {}
    require(state["candidate"]==candidate and state["state"]=="linked" and
            state.get("leaseMatchesAddress") and state.get("echoProbe") and
            clock.get("stampUs") and 0<=now()-clock["stampUs"]<6000000,
            "Start the matching monitor and check connectivity and echo probe availability")
    require(not (board["failures"] or state["front"]["recoveries"] or
                 state["hardware"]["errors"] or state.get("discovery",{}).get("awayPmFailed")),
            "Recovery or hardware fault during this boot. Stopping transmission")
    return board["boots"],state["front"]["session"],board["ends"]


def phase(directory,order):
    # Use recent requests only for scheduling. Verify actual visits and scans after capture.
    with (directory/"timing.jsonl").open("rb") as f:
        skip=max(0,os.fstat(f.fileno()).st_size-2**21)
        if skip:
            f.seek(skip)
            f.readline()
        rows=[json.loads(line) for line in f if line.endswith(b"}\n")]
    require(rows,"AWDL monitor has not published a complete timeline")
    last=rows[-1]
    key=last["candidate"],last["capture"],last["boots"]
    if order:
        for row in reversed(rows):
            if (row["candidate"],row["capture"],row["boots"])!=key:
                break
            for r in reversed(row.get("decision",[])):
                if (r["event"]=="request" and r["index"]==2 and r["channel"]==149 and
                        r["boot"]==key[2] and 0<=now()-r["atUs"]<20000000 and
                        r["slotEndUs"]-65536<=r["atUs"]<r["slotEndUs"]):
                    return key,r["slotEndUs"]-65536
        raise ValueError("No recent channel 149 slot 2. Use --free to run independently of AWDL phase")
    return key,now()


def pattern(turn):
    # Alternate two orders, leaving a gap or inserting a regular echo after packet 8. Use two offsets as controls.
    offset,extra=((-1000,0),(83000,1),(222000,0),(83000,0),(222000,1),
                  (315000,0),(222000,1),(83000,0),(222000,0),(83000,1))[turn%10]
    return offset, (16000 if (turn//10+turn//5)%2==0 else 34000) if extra else 0


def burst(sock,ifindex,router,run,seq,base,extra,scale):
    slots=[i*55 for i in range(8)]+([extra] if extra else [])
    payloads={seq+i:message(run,seq+i) for i in range(len(slots))}
    pending={}
    for i,delay in enumerate(slots):
        # Alignment is best effort. Record actual send times instead of deriving them from requested intervals.
        remaining=base+delay-now()
        if remaining>1000:
            time.sleep((remaining-500)/1e6)
        while now()<base+delay:
            pass
        packet=payloads[seq+i]
        start=now()
        require(sock.send(packet)==len(packet),"Incomplete echo transmission")
        pending[seq+i]=dict(startUs=start,sentUs=now(),seq=seq+i,extra=i==8)
    limit=now()+900000
    while pending:
        wait=limit-now()
        if wait<=0 or not select([sock],[],[],wait/1e6)[0]:
            for p in pending.values():
                yield dict(p,timeout=True)
            raise ValueError("Missing replies. Saved timed-out sequence numbers and stopped")
        data,aux,flags,peer=sock.recvmsg(4096,512)
        read=now()
        pos=(data[0]&15)*4 if data and data[0]>>4==4 else 0
        if flags or peer[0]!=router or data[pos:pos+2]!=bytes(2) or len(data)<pos+8:
            continue
        number=struct.unpack_from("!H",data,pos+6)[0]
        if number not in pending or data[pos+6:]!=payloads[number][6:]:
            continue
        meta={(l,t):d for l,t,d in aux}
        iface=meta.get((socket.IPPROTO_IP,20),b"")
        ts=meta.get((socket.SOL_SOCKET,4),b"")
        require(len(iface)>=4 and struct.unpack_from("=H",iface,2)[0]==ifindex and len(ts)==8,
                "Reply missing the expected interface or kernel monotonic timestamp")
        received=struct.unpack("=Q",ts)[0]*scale[0]//scale[1]//1000
        p=pending.pop(number)
        require(p["startUs"]<=received<=read+2,"Echo clocks disagree")
        yield dict(p,kernelUs=received,readUs=read,rttUs=received-p["startUs"])


def open_record(path):
    return open(path,"x",encoding="utf-8",opener=lambda p,m:os.open(p,m,0o600))


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("output",type=Path,help="create a local echo JSONL file and stop if it exists")
    cli.add_argument("--directory",type=Path,default=Path("build/products/mediatek/debug/all"))
    cli.add_argument("--cycles",type=int,choices=range(1,11),default=4,help="10 groups and 84 packets per round")
    cli.add_argument("--free",action="store_true",help="send one group per second without requiring channel 149 announcement windows")
    args=cli.parse_args()
    require(sys.platform=="darwin","Requires a local macOS host")
    directory=args.directory
    report=json.loads((directory/"report.json").read_text())
    require(report.get("home_echo"),"Echo diagnostics disabled in this candidate")
    candidate=report["inputs_sha256"][:12]
    state=latest(directory,candidate)
    dev="en1"
    index=socket.if_nametoindex(dev)
    addr=gateway(dev)
    run=secrets.randbelow(2**32-1)+1
    seq=1
    previous=0
    scale=(ctypes.c_uint32*2)()
    lib=ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    require(lib.mach_timebase_info(ctypes.byref(scale))==0 and all(scale),"Cannot read the timebase")
    key,anchor=phase(directory,not args.free)
    require(key[0]==candidate and key[2]==state[0],"Timeline does not match the candidate package")
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM,socket.IPPROTO_ICMP) as sock:
        # Local SDK and XNU bsd/netinet/{in.h,ip_input.c} and
        # bsd/sys/socket.h define IP_BOUND_IF, IP_RECVIF and SO_TIMESTAMP_MONOTONIC.
        sock.setsockopt(socket.IPPROTO_IP,25,index)
        sock.setsockopt(socket.IPPROTO_IP,20,1)
        sock.setsockopt(socket.SOL_SOCKET,0x0800,1)
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,65536)
        require(sock.getsockopt(socket.IPPROTO_IP,25)==index,"Socket not bound to Wi-Fi")
        require(sock.getsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF)>=65536,"Insufficient socket receive buffer")
        sock.bind((addr[1],0))
        sock.connect((addr[0],0))
        with open_record(args.output) as f:
            for turn in range(10*args.cycles):
                if turn%5==0:
                    require(gateway(dev)==addr,"Gateway or lease changed")
                    current,anchor=phase(directory,not args.free)
                    require(current==key,"Monitor or device generation changed")
                require(latest(directory,candidate)==state,"Connection or boot changed")
                offset,extra=pattern(turn)
                if args.free:
                    offset=0
                while anchor+offset<max(now()+30000,previous+400000):
                    anchor+=1000000 if args.free else 1048576
                previous=anchor+offset
                for p in burst(sock,index,addr[0],run,seq,previous,extra,scale):
                    record=dict(p,run=run,burst=turn,plannedUs=previous,offsetUs=offset,
                                candidate=candidate,capture=key[1],boot=key[2])
                    print(json.dumps(record),file=f,flush=True)
                seq+=8+bool(extra)
                if turn%10==9:
                    print(f"Verified Wi-Fi gateway replies {seq-1}",flush=True)


if __name__=="__main__":
    main()
