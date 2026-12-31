# Test the rules yourself

`test_rules.py` runs every rule of this repo on public recordings of real attacks and shows in which file it found something.

## 1. Get the recordings

```bash
mkdir recordings && cd recordings
git clone --depth 1 https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES
git clone --depth 1 https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack
git clone --depth 1 https://github.com/Yamato-Security/hayabusa-sample-evtx
git clone --depth 1 https://github.com/SigmaHQ/sigma
git clone --depth 1 https://github.com/OTRF/Security-Datasets
```

These files contain traces of attacks. Your antivirus may react. Use a test machine.

## 2. Run the test

```bash
pip install sigma-cli pysigma-backend-sqlite evtx pyyaml
python3 tools/test_rules.py recordings
```

The last result is in [results.txt](results.txt).

## Testing for false positives

Matching an attack recording is only half the work. Before you turn a rule into an alert, run it against activity with no attack in it, to see what it flags by mistake:

- your own logs, at least 30 days, are the best source;
- public benign collections, such as the normal datasets in the OTRF Security Datasets.

Keep a rule only if it stays quiet on normal activity as well as firing on the attack.

## What it proves, and what it does not

It proves that the rule finds the attack in these recordings. It does not tell you how many false alerts you will have, because the recordings contain no normal activity from your company.

One rule was removed because no recording could test it (logon with NTLMv1). Paths 3, 19 and 20 have no rule at all. Their pages explain why.
