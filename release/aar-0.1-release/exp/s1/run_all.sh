#!/usr/bin/env bash
# Runs every suite of the reference harness for BINDING-0.1-draft-10 and prints one summary line each.
# A suite passes only when it exits 0 and prints its expected summary with the expected count. Nothing is skipped.
# Requirements: Python 3.10+, the packages in requirements.txt at or above the versions listed there (all required), and the
# OpenSSL command line, 3.0 or later. requirements-tested.txt pins the exact versions the author ran. Offline.
# The environment and every summary line are written to run-record.txt beside this script.
cd "$(dirname "$0")"
REC=run-record.txt
python3 - <<'PY' || exit 2
import importlib.metadata as md, re, sys, platform, subprocess
need = {}
for line in open('requirements.txt'):
    line = line.split('#')[0].strip()
    if line: name, ver = line.split('>='); need[name.strip()] = ver.strip()
def key(v):   # PEP 440 release numbers, and a pre, dev or local release counts as below its release (round 14h, GPT)
    m = re.match(r'(\d+(?:\.\d+)*)(.*)$', v); rel = tuple(int(x) for x in m.group(1).split('.')) + (0,) * 3
    return rel[:4] + ((0,) if re.match(r'(a|b|rc|c|\.?dev|\.?pre|alpha|beta)', m.group(2) or '', re.I) else (1,))
bad = []
lines = [f'python {platform.python_version()}', f'platform {platform.platform()}']
for name, ver in need.items():
    try: have = md.version(name)
    except md.PackageNotFoundError: bad.append(f'{name} missing (needs {ver} or later)'); continue
    lines.append(f'{name} {have}')
    if key(have) < key(ver): bad.append(f'{name} {have} is older than {ver}')
if sys.version_info < (3, 10): bad.append(f'python {platform.python_version()} is older than 3.10')
try:
    o = subprocess.run(['openssl', 'version'], capture_output=True, text=True).stdout.strip(); lines.append(o)
    m = re.match(r'OpenSSL (\d+)\.', o)
    if not m or int(m.group(1)) < 3: bad.append(f'openssl command line is not 3.0 or later: {o!r}')
except FileNotFoundError: bad.append('the openssl command line is not on the path')
if bad:
    print('environment does not meet the requirements, nothing was run:'); [print('  ' + b) for b in bad]
    open('run-record.txt', 'w').write('environment\n' + '\n'.join('  ' + l for l in lines) + '\nrejected\n' + '\n'.join('  ' + b for b in bad) + '\nresult: ENVIRONMENT REJECTED, nothing was run\n'); sys.exit(1)
open('run-record.txt', 'w').write('environment\n' + '\n'.join('  ' + l for l in lines) + '\nsuites\n')
print('environment: ' + ', '.join(lines))
PY
fail=0
NV=$(python3 -c "import json; print(len(json.load(open('INVENTORY.json'))['vectors']))")   # pinned, not counted from the files present
NV15=$(python3 -c "import json; print(len(json.load(open('INVENTORY-v15.json'))['vectors']))")   # corpus v15, pinned the same way (round 14n)
# run NAME EXPECTED_REGEX COMMAND...: the suite must exit 0 and its output must contain a line matching EXPECTED_REGEX
run() { local name="$1" want="$2"; shift 2; local out rc line
        out=$("$@" 2>&1); rc=$?
        line=$(printf '%s\n' "$out" | grep -E "$want" | tail -1)
        if [ $rc -eq 0 ] && [ -n "$line" ] && ! printf '%s\n' "$out" | grep -qiE '(^| )skip(ped)?( |$|:)'; then
            printf '%-34s %s\n' "$name" "$line"; printf '  PASS %s: %s\n' "$name" "$line" >> "$REC"
        else
            printf '%-34s FAILED (exit %s, expected a line matching: %s)\n' "$name" "$rc" "$want"
            printf '%s\n' "$out" | tail -5 | sed 's/^/   | /'
            printf '  FAIL %s: exit %s\n' "$name" "$rc" >> "$REC"; fail=1
        fi; }
run "corpus inventory (pinned)"       "^$NV/$NV vectors as pinned, "                    python3 inventory14.py
run "Ed25519 and binding self tests"   '^17 PASS of 17$'                                   python3 binding.py
run "independent cryptography"         '^0 failures$'                                      python3 crypto_independent.py
run "external Ed25519 sets (pinned)"   '^914/914 CCTV vectors'                             python3 ed25519_external14.py
run "schema cases (scenario10)"        '^112/112 schema cases pass$'                       python3 schema10_cases.py
run "record outputs (run10)"           '^results10.json written$'                           bash -c 'rm -f results10.json && python3 run10.py >/dev/null && test -s results10.json && echo results10.json written'
run "record checks (expect10)" '^20/20 expected lines present'            python3 expect10.py
run "RFC 3161 negative controls"       '^116/116 negative controls pass$'                  python3 neg_s2v5.py
run "real freetsa.org tokens"          '^9 of 9 bounds at 2026-12-05T23:30:11Z$'           python3 -c "
import subprocess, sys
r = subprocess.run([sys.executable, 'run_s2v5.py'], capture_output=True, text=True)
n = r.stdout.count(\"upper_bound': '2026-12-05T23:30:11Z\")
print(f'{n} of 9 bounds at 2026-12-05T23:30:11Z'); sys.exit(r.returncode or (n != 9))"
run "temporary folder with spaces"     '^9 of 9 bounds at 2026-12-05T23:30:11Z$'           python3 -c "
import subprocess, sys, os, tempfile
d = os.path.join(tempfile.mkdtemp(), 'folder with spaces'); os.mkdir(d)
r = subprocess.run([sys.executable, 'run_s2v5.py'], capture_output=True, text=True, env=dict(os.environ, TMPDIR=d))
n = r.stdout.count(\"upper_bound': '2026-12-05T23:30:11Z\")
print(f'{n} of 9 bounds at 2026-12-05T23:30:11Z'); sys.exit(r.returncode or (n != 9))"
run "portability, step 6 (supplementary)" '^90 portability cases: [0-9]+ agree \([0-9]+ accepted, [0-9]+ refused at the intended condition\), [0-9]+ known limits, 3 outside the profile, 0 refused for another reason, 0 not evaluated, 0 new differences$' python3 portability14.py
run "step 6 trace handling"          '^35 PASS of 35 trace checks$'                    python3 test_trace14.py
run "time bound arithmetic (R10-12)"  '^12 PASS of 12 bound cases$'                    python3 test_bound14.py
run "UTF-8 byte boundary (R3-11)"     '^11/11 byte cases pass$'                           python3 test_utf8_14.py
run "comparator and form (8.3, 8.5)"   '^30 PASS of 30 '                                   python3 test_compare14.py
run "round 14n checks (diag, trace)"   '^16 PASS of 16 round 14n checks$'                  python3 test_r15.py
run "corpus v14 (8.5 and registry)"    "^$NV/$NV vectors agree"                            python3 run_corpus14.py
run "schemas against corpus v14"       "^$NV vectors, [0-9]+ with deliberately invalid contexts, 0 problems$" python3 validate_schemas14.py
run "corpus inventory v15 (pinned)"    "^$NV15/$NV15 vectors as pinned, "                  python3 inventory15.py
run "corpus v15 (8.5 and registry)"    "^$NV15/$NV15 vectors agree"                        python3 run_corpus14.py corpus/v15
run "schemas against corpus v15"       "^$NV15 vectors, [0-9]+ with deliberately invalid contexts, 0 problems$" python3 validate_schemas14.py corpus/v15
echo; if [ $fail = 0 ]; then echo "ALL SUITES PASS"; echo "result: ALL SUITES PASS" >> "$REC"; else echo "SOME SUITE FAILED"; echo "result: SOME SUITE FAILED" >> "$REC"; fi
exit $fail
