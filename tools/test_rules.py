"""Runs every rule in this repo against public recordings of real attacks.

1. Download the recordings (see tools/README.md) in a folder.
2. pip install sigma-cli pysigma-backend-sqlite evtx pyyaml
3. python3 tools/test_rules.py <folder>

The rules are converted by pySigma to SQL and executed on a local database, so the test uses the rule itself.
"""
import collections, glob, json, pathlib, sqlite3, sys, datetime
import yaml
from evtx import PyEvtxParser
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingPipeline

ROOT = pathlib.Path(__file__).resolve().parent.parent
# Names found in the recordings, used in place of your own names.
TEST_NAMES = """
name: test
priority: 10
vars:
  tier0_admins: [admin01, admmig]
  tier0_hosts: [ROOTDC1.offsec.lan, ROOTDC2.offsec.lan]
  sync_accounts: [MSOL_example]
transformations:
  - id: fill
    type: value_placeholders
"""
SOURCE = {"security": "Channel='Security'",
          "system": "Channel='System'",
          "application": "Channel='Application'",
          "registry_set": "EventID='13' AND Channel LIKE '%Sysmon%'",
          "process_creation": "((EventID='1' AND Channel LIKE '%Sysmon%') OR (EventID='4688' AND Channel='Security'))"}

def load(folder):
    seen, events = set(), []
    for f in sorted(glob.glob(folder + "/**/*.evtx", recursive=True)):
        try:
            for r in PyEvtxParser(f).records_json():
                e = json.loads(r["data"])["Event"]; s = e["System"]
                i = s["EventID"]; i = i["#text"] if isinstance(i, dict) else i
                d = e.get("EventData") or {}
                raw = d if isinstance(d, dict) else {}
                texts = raw.get("Data")
                texts = texts.get("#text") if isinstance(texts, dict) else texts
                d = {k: str(v) for k, v in d.items() if v is not None and not isinstance(v, (dict, list))} if isinstance(d, dict) else {}
                if texts: d["Data"] = " ".join(map(str, texts)) if isinstance(texts, list) else str(texts)
                d.update(Provider_Name=s["Provider"]["#attributes"].get("Name", ""), EventID=str(i), Channel=s["Channel"], Computer=s.get("Computer") or "",
                         Time=s["TimeCreated"]["#attributes"]["SystemTime"])
                if str(i) == "4688" and "CommandLine" not in d: d["CommandLine"] = ""
                key = json.dumps(d, sort_keys=True)
                if key not in seen:                      # the collections share some files
                    seen.add(key); d["File"] = pathlib.Path(f).name; events.append(d)
        except Exception:
            continue
    return events

def main(folder):
    events = load(folder)
    rules = sorted(ROOT.glob("paths/*/rules/*.yml"))
    fields = {"EventID", "Channel", "Computer", "Time", "File"}
    def walk(x):
        if isinstance(x, dict):
            for k, v in x.items(): fields.add(k.split("|")[0]); walk(v)
        elif isinstance(x, list): [walk(v) for v in x]
    docs = {r: list(yaml.safe_load_all(r.read_text())) for r in rules}
    for ds in docs.values(): walk(ds[0]["detection"])
    fields.discard("condition"); fields.add("TargetUserName"); fields.add("IpAddress")
    cols = sorted(fields)
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE ev (" + ",".join(f'"{c}" TEXT' for c in cols) + ")")
    db.executemany("INSERT INTO ev VALUES (" + ",".join("?" * len(cols)) + ")", [[e.get(c) for c in cols] for e in events])
    print(f"{len(events)} unique events loaded (after de-duplication)\n")
    failed = 0
    for r in rules:
        d = docs[r][0]; ls = d["logsource"]
        backend = sqliteBackend(processing_pipeline=ProcessingPipeline.from_yaml(TEST_NAMES))
        sql = backend.convert(SigmaCollection.from_yaml(yaml.safe_dump(d)))[0].split("WHERE", 1)[1]
        where = f"{SOURCE[ls.get('service') or ls['category']]} AND ({sql})"
        hits = db.execute(f"SELECT File, Time, IpAddress, TargetUserName FROM ev WHERE {where}").fetchall()
        note = ""
        if len(docs[r]) > 1:                             # correlation: many accounts from one address
            c = docs[r][1]["correlation"]; need = c["condition"]["gte"]; best = {}
            by = collections.defaultdict(list)
            for f, t, ip, u in hits: by[(f, ip)].append((datetime.datetime.fromisoformat(t[:19]), u))
            for k, v in by.items():
                for t0, _ in v:
                    n = len({u for t, u in v if 0 <= (t - t0).total_seconds() <= 300})
                    best[k] = max(best.get(k, 0), n)
            good = {k: n for k, n in best.items() if n >= need}
            note = f" -> correlation fired {len(good)} time(s), up to {max(good.values(), default=0)} accounts"
            hits = [h for h in hits if (h[0], h[2]) in good]
        failed += not hits
        print(("OK  " if hits else "NONE"), r.parent.parent.name, "/", r.name, "-", len(hits), "events" + note)
        for f, n in collections.Counter(h[0] for h in hits).most_common(6): print("       ", n, f)
    sys.exit(bool(failed))

main(sys.argv[1])
