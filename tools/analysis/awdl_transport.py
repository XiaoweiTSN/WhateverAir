"""Display connection evidence for this transfer only. Check connections, sockets and file arrival separately."""
import json
import re
import subprocess
import sys


PREDICATE = ('(process == "kernel" AND subsystem BEGINSWITH "com.apple.xnu.net" '
             'AND eventMessage CONTAINS "process: sharingd:") OR '
             '(process == "sharingd" AND subsystem BEGINSWITH "com.apple.network")')
SIGNALS = re.compile(r"\b(connect_stall|connected|connecting|cancelled|disconnected|"
                     r"failed|timeout|ready|satisfied|unsatisfied|quic|tcp|udp)\b", re.I)


def event(row):
    """Print only approved fields. Never combine bytes from different connections based on proximity in time."""
    if not isinstance(row, dict):
        return None
    stamp = re.match(r"\d{4}-\d\d-\d\d[ T](\d\d:\d\d:\d\d\.\d{3})", str(row.get("timestamp")))
    msg = row.get("eventMessage")
    if not stamp or not isinstance(msg, str):
        return None
    result = dict(time=stamp[1])
    process = str(row.get("processImagePath")).rsplit("/", 1)[-1]
    sub = str(row.get("subsystem"))
    interface = re.search(r"\binterface:\s*((?:awdl|en|llw|utun|lo)\d{1,4})\b", msg)
    if interface:
        result["interface"] = interface[1]
    if process == "kernel" and sub.startswith("com.apple.xnu.net"):
        kind = re.match(r"(tcp|udp)(?: (connect(?:ed)?|accept(?:ed)?)\b|_(connection_summary)\b)", msg)
        socket = re.search(r"\bso_gencnt:\s*(\d{1,20})\b", msg)
        counts = re.search(r"\bbytes in/out:\s*(\d{1,20})/(\d{1,20})\b", msg)
        if not kind or not socket or not counts or not re.search(r"\bprocess: sharingd:\d+\b", msg):
            return None
        result.update(socket=int(socket[1]), transport=kind[1], phase=kind[2] or kind[3],
                      rx=int(counts[1]), tx=int(counts[2]))
    elif process == "sharingd" and sub.startswith("com.apple.network"):
        ids = set(re.findall(r"\[(C\d+(?:\.\d+)*)\b", msg))
        if len(ids) != 1:
            return None
        result.update(connection=ids.pop(), signals=sorted(set(SIGNALS.findall(msg.lower()))))
        if not result["signals"] and not interface:
            return None
    else:
        return None
    return result


def main():
    print("Recording connection evidence only. Check delivery and the actual transfer interface separately. Press Control-C to stop.", file=sys.stderr)
    with subprocess.Popen(["/usr/bin/log", "stream", "--style", "ndjson", "--level", "info",
                           "--predicate", PREDICATE], stdout=subprocess.PIPE, text=True) as log:
        try:
            for line in log.stdout:
                try:
                    item = event(json.loads(line))
                except json.JSONDecodeError:
                    continue
                if item:
                    print(json.dumps(item), flush=True)
        except KeyboardInterrupt:
            return 0
        finally:
            if log.poll() is None:
                log.terminate()
        return log.wait()


if __name__ == "__main__":
    sys.exit(main())
