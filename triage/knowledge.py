"""Collects what's known about a vulnerability and finds the parts that matter for one question.

Advisories are often a single sentence. The fix itself says which functions changed, but it can be
thousands of lines, so it's cut into pieces and searched.
"""
import math
import re
from collections import Counter

from . import net


def words(text):
    """Splits code names too: safe_load and safeLoad both become safe, load (and stay whole)."""
    out = []
    for word in re.findall(r"[A-Za-z_$][\w$]*", text):
        parts = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", word)
        out += [word.lower(), *(p.lower() for p in parts if len(parts) > 1 and len(p) > 2)]
    return out


def patches(advisory, limit=3):
    """Text of the commits or pull requests that fixed it."""
    urls = []
    for ref in advisory.get("references", []):
        found = re.match(r"(https://github\.com/[\w.-]+/[\w.-]+/(?:commit/[0-9a-f]{7,40}|pull/\d+))", ref["url"])
        if found and found[1] not in urls:
            urls.append(found[1])
    urls.sort(key=lambda u: "/pull/" in u)
    out = []
    for url in urls[:limit]:
        text = net.get(url + ".patch", max_age=10**9)
        if text:
            out.append((url, text.decode(errors="replace")[:1_500_000]))
    return out


def pieces(advisory):
    out = [{"source": "advisory", "text": part.strip()} for part in re.split(r"\n(?=#)", advisory.get("details", "")) if part.strip()]
    out = [{"source": "advisory", "text": p["text"][i:i + 2500]} for p in out for i in range(0, len(p["text"]), 2500)]
    for url, text in patches(advisory):
        for file_part in re.split(r"(?=^diff --git )", text, flags=re.M)[1:]:
            name = re.match(r"diff --git a/(\S+)", file_part)
            if not name or re.search(r"(lock|\.min\.js|\.map|\.snap|CHANGE\w*|\.svg)", name[1]):
                continue
            for hunk in re.split(r"(?=^@@ )", file_part, flags=re.M)[1:]:
                out.append({"source": f"{url.rpartition('/')[2][:10]} {name[1]}", "text": hunk[:2500]})
    return out


def relevant(advisory, k=10):
    """The advisory's own text first, then the patch pieces that best match it (BM25)."""
    everything = pieces(advisory)
    about = [p for p in everything if p["source"] == "advisory"][:6]
    patch = [p for p in everything if p["source"] != "advisory"]
    if len(patch) <= k:
        return about + patch
    query = set(words(advisory.get("summary", "") + " " + advisory.get("details", "")))
    counts = [Counter(words(p["source"] + " " + p["text"])) for p in patch]
    seen = Counter(w for c in counts for w in c)
    average = sum(map(sum, (c.values() for c in counts))) / len(counts)

    def score(count):
        length = sum(count.values())
        return sum(math.log(1 + (len(patch) - seen[w] + 0.5) / (seen[w] + 0.5)) * count[w] * 2.2 / (count[w] + 1.2 * (0.25 + 0.75 * length / average))
                   for w in query if w in count)
    order = sorted(range(len(patch)), key=lambda i: -score(counts[i]) * (0.6 if re.search(r"test|spec|docs?/", patch[i]["source"]) else 1))
    return about + [patch[i] for i in sorted(order[:k])]
