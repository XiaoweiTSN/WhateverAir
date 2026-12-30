"""Generate supported regional channel intersections from a pinned wireless-regdb snapshot."""
import hashlib
import math
import re
from tools.core import upstream
from tools.core.common import require

REVISION = upstream.revision("regdb")
CHANNELS = [*range(1, 14), *range(36, 65, 4), *range(100, 145, 4), *range(149, 166, 4)]
PAIRS_5G = ((36, 40), (44, 48), (52, 56), (60, 64), (100, 104), (108, 112),
            (116, 120), (124, 128), (132, 136), (140, 144), (149, 153), (157, 161))
QUADS_5G = ((36, 40, 44, 48), (52, 56, 60, 64), (100, 104, 108, 112),
            (116, 120, 124, 128), (132, 136, 140, 144), (149, 153, 157, 161))
ALLOWED_FLAGS = {"NO-IR", "DFS", "NO-OUTDOOR", "AUTO-BW", "wmmrule=ETSI"}
PATTERN = re.compile(r"\(([\d.]+)\s*-\s*([\d.]+)\s*@\s*([\d.]+)\),\s*\(([\d.]+)( mW)?\)(.*)")


def _ranges(text, country):
    require(re.fullmatch(r"(?:00|[A-Z]{2})", country), "Expected two uppercase letters or 00")
    block = re.search(rf"^country {country}:[^\n]*\n((?:(?!country ).*(?:\n|$))*)", text, re.M)
    require(block, "Region missing from pinned regulatory database")
    ranges = []
    for row in block[1].splitlines():
        line = row.partition("#")[0].strip()
        if not line:
            continue
        match = PATTERN.fullmatch(line)
        if not match:
            continue
        lo, hi, width, power = map(float, match.groups()[:4])
        if match[5]:
            power = 10 * math.log10(power)
        flags = {f.strip() for f in match[6].split(",")} - {""}
        ranges.append((lo, hi, width, power, flags))
    return ranges


def rules(text, country, indoor=True):
    ranges = _ranges(text, country)
    for channel in CHANNELS:
        center = 2407 + 5 * channel if channel < 14 else 5000 + 5 * channel
        covered = [r for r in ranges if r[0] <= center - 10 and r[1] >= center + 10 and r[2] >= 20]
        if not covered:
            continue
        flags = set().union(*(r[4] for r in covered))
        if flags - ALLOWED_FLAGS:
            continue
        restricted, dfs = "NO-OUTDOOR" in flags, "DFS" in flags
        # Keep board calibration and reserve 3 dB for both chains combined. Measure actual power separately from this command limit.
        power = math.floor(2 * min(20, min(r[3] for r in covered))) - 6
        active = power > 0 and "NO-IR" not in flags and not dfs and (indoor or not restricted)
        yield channel, max(0, power), active, restricted, dfs


def wide_rules(text, country, indoor=True, max_width=80):
    """Allow contiguous 40/80 MHz blocks only under one rule covering all 20 MHz subchannels."""
    require(max_width in (20, 40, 80), "Regional tables support only 20, 40 and 80 MHz")
    if max_width == 20:
        return []
    ranges = _ranges(text, country)
    active = {c for c, _, ok, _, _ in rules(text, country, indoor) if ok}
    result = []
    for band, primary, center, width, parts in _candidates(max_width):
        if any(ch not in active for ch in parts):
            continue
        freq = (2407 if band == 2 else 5000) + 5 * center
        half = width / 2
        covered = [r for r in ranges if r[0] <= freq - half and r[1] >= freq + half and r[2] >= width]
        if not covered:
            continue
        flags = set().union(*(r[4] for r in covered))
        if flags - ALLOWED_FLAGS:
            continue
        restricted, dfs = "NO-OUTDOOR" in flags, "DFS" in flags
        power = math.floor(2 * min(20, min(r[3] for r in covered))) - 6
        if power > 0 and "NO-IR" not in flags and not dfs and (indoor or not restricted):
            result.append((band, primary, center, width))
    return result


def _candidates(max_width):
    candidates = []
    for p in range(1, 10):
        candidates.append((2, p, p + 2, 40, (p, p + 4)))
    for p in range(5, 14):
        candidates.append((2, p, p - 2, 40, (p - 4, p)))
    for a, b in PAIRS_5G:
        c = (a + b) // 2
        candidates.append((5, a, c, 40, (a, b)))
        candidates.append((5, b, c, 40, (a, b)))
    if max_width >= 80:
        for quad in QUADS_5G:
            c = quad[0] + 6
            for p in quad:
                candidates.append((5, p, c, 80, quad))
    return candidates


def write(work, country, indoor, name="region", bandwidth=20):
    raw = upstream.read("regdb", "db.txt")
    text = raw.decode()
    entries = list(rules(text, country, indoor))
    wide = wide_rules(text, country, indoor, bandwidth)
    require(0 < len(entries) <= 64 and len(wide) <= 96, "No usable dual-band channels or wide-channel table overflow")
    rows = ["    {" + ", ".join(str(int(x)) for x in item) + "}," for item in entries]
    if wide:
        wide_rows = ["    {" + ", ".join(str(int(x)) for x in item) + "}," for item in wide]
        source = [f'{{"{country}", {int(indoor)}, {{', *rows, f'}}, {len(entries)}, {{',
                  *wide_rows, f'}}, {len(wide)}}}']
    else:
        source = [f'{{"{country}", {int(indoor)}, {{', *rows, f'}}, {len(entries)}}}']
    (work / (name + ".inc")).write_text("\n".join(source) + "\n")
    (work / "wireless-regdb.LICENSE").write_bytes(upstream.read("regdb", "LICENSE"))
    report = dict(country=country, indoor=indoor, bandwidth_mhz=bandwidth, revision=REVISION,
                  digest=hashlib.sha256(raw).hexdigest(),
                  active=[c for c, _, a, _, _ in entries if a],
                  passive=[c for c, _, a, _, _ in entries if not a])
    if wide:
        report["wide_count"] = len(wide)
    return report


def database(work):
    """Share identical regulatory rows. Index each band by full channel specification to retain all primary choices."""
    raw = upstream.read("regdb", "db.txt")
    text = raw.decode()
    codes = sorted(re.findall(r"^country (00|[A-Z]{2}):", text, re.M))
    require(len(set(codes)) == len(codes) == 183 and codes[0] == "00", "Region index differs from pinned version")
    wide = [entry[:4] for entry in _candidates(80)]
    bands = [[spec for spec in wide if spec[0] == band] for band in (2, 5)]
    require(len(bands[0]) <= 32 and len(bands[1]) <= 64 and len(wide) <= 96, "Wide-channel bitmap overflow")
    profiles, index, active_by_country = {}, [], {}
    for code in codes:
        words = [0] * len(CHANNELS)
        for ch, power, active, indoor, dfs in rules(text, code):
            require(0 <= power <= 255, "Power field overflow")
            words[CHANNELS.index(ch)] = 0x800 | (dfs << 10) | (indoor << 9) | (active << 8) | power
        active_by_country[code] = [ch for ch, v in zip(CHANNELS, words) if v & 256]
        allowed = set(wide_rules(text, code))
        masks = [sum(1 << i for i, spec in enumerate(rows) if spec in allowed) for rows in bands]
        key = (tuple(words), *masks)
        index.append(f'{{"{code}",{profiles.setdefault(key, len(profiles))}}}')
    def values(items):
        return ",".join(map(str, items))
    rows = ["inline constexpr uint8_t channels[]={" + values(CHANNELS) + "};"]
    for n, specs in zip((2, 5), bands):
        rows.append(f"inline constexpr ChannelSpec wide{n}[]={{" +
                    values("{" + values(spec) + "}" for spec in specs) + "};")
    rows.append("inline constexpr ProfileRow profiles[]={")
    for words, lo, hi in profiles:
        rows.append("{{" + values(words) + "}," + f"{lo}u,{hi}ull" + "},")
    rows.extend(["};", "inline constexpr Country countries[]={" + values(index) + "};"])
    (work / "regdb.inc").write_text("\n".join(rows) + "\n")
    return dict(revision=REVISION, countries=len(codes), profiles=len(profiles),
                channels_by_country=active_by_country, digest=hashlib.sha256(raw).hexdigest())
