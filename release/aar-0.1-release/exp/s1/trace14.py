# Checks a step 6 trace, research evidence only (round 14m, GPT item 3, run A10). It never changes a verification result.
#
# Two separate things are checked. Verification independence is a property of the reference: a trace line that cannot be
# written is skipped and counted in s2v5.STEP6_TRACE, and the result stays the same. Trace completeness is checked here.
#
# Two writers add lines. The reference adds one line per step 6 OpenSSL run (keys attime, argv, returncode, stdout, stderr)
# and keeps, besides its counts, a SHA-256 over the exact bytes of the lines it wrote, in order. portability14.py creates the
# file, adds one line naming each case before that case's runs (keys case, form), and keeps the same kind of digest of its
# own lines and, for each of them, how many run lines the reference had written before it. Those writes belong to the
# suite, not to the reference, and are counted separately.
#
# A trace is complete when all of these hold:
#  - neither writer reports a line it could not write, and the file was created;
#  - every line the run added is a well formed entry: valid JSON, exactly the keys of its kind, and each value of its type
#    (attime an integer, argv a non-empty list of strings, returncode an integer, stdout and stderr strings, case and form
#    strings). A boolean is not an integer here, and a blank line or a last line without its newline is malformed;
#  - the run lines read back, in file order, have the count and the digest the reference reports, and so do the case lines
#    with the suite's count and digest;
#  - each case line stands after exactly as many run lines as the suite recorded when it wrote it.
# Equal digests mean the same lines in the same order, so a line lost and replaced by a copy of another, lines reordered, or a
# value edited makes the trace INCOMPLETE. This checks the file against what its writers say they wrote. It cannot show that
# the writers themselves recorded every OpenSSL run, which rests on the reference's code and on test_trace14.py.
#
# For each run line it also counts runs whose exit status and success line disagree: exit 0 without a line that is exactly
# "Verification: OK", or that line with a nonzero exit. A disagreement is reported, not counted against completeness. This
# reads the output of the reference's own "openssl ts -verify" runs. It does not classify their diagnostics.
#
# Round 14n (GPT item 2): the writers' state is kept beside the trace, so the comparison can be repeated after the run.
# record() writes FILE.commitments.json with the starting offset, each writer's count, failed writes and digest, the case
# positions, whether the file was created, and the verdict line. It is research evidence like the trace, written in a guarded
# way, and never changes a result, a count, a printed line or an exit status. recheck() reads that record and the trace and
# gives the verdict again, so a reviewer holding the archived pair can repeat the check without the writers' process.
#
# Usage: python3 trace14.py FILE checks the form of a whole file only, because completeness needs what the writers recorded.
#        python3 trace14.py --recheck FILE repeats the completeness check from FILE.commitments.json and prints whether the
#        verdict is the one recorded.
import hashlib, json, sys

RUN_KEYS = {'attime', 'argv', 'returncode', 'stdout', 'stderr'}
MARK_KEYS = {'case', 'form'}

def is_int(x): return type(x) is int   # bool is a subclass of int in Python and is refused

def kind(e):
    """'run', 'marker' or None for an entry that is neither, with every value of its type."""
    if not isinstance(e, dict): return None
    if set(e) == RUN_KEYS and is_int(e['attime']) and isinstance(e['argv'], list) and e['argv'] and all(isinstance(a, str) for a in e['argv']) \
       and is_int(e['returncode']) and isinstance(e['stdout'], str) and isinstance(e['stderr'], str): return 'run'
    if set(e) == MARK_KEYS and isinstance(e['case'], str) and isinstance(e['form'], str): return 'marker'
    return None

def read(path, offset=0):
    """What a trace holds from byte offset on. 'unreadable' is set when the file cannot be read."""
    c = {'runs': 0, 'exit0': 0, 'nonzero': 0, 'disagree': 0, 'markers': 0, 'malformed': 0, 'unreadable': None,
         'run_digest': hashlib.sha256(), 'marker_digest': hashlib.sha256(), 'marker_positions': []}
    try:
        with open(path, 'rb') as f: f.seek(offset); data = f.read()
    except Exception as x:
        c['unreadable'] = f'{type(x).__name__}'; return c
    lines = data.split(b'\n')
    if lines[-1] == b'': lines.pop()                    # the newline that ends the last line, or an empty file
    else: c['malformed'] += 1; lines.pop()              # a last line cut short, without its newline
    for raw in lines:
        try: e = json.loads(raw)
        except Exception: c['malformed'] += 1; continue  # a blank line also lands here
        k = kind(e)
        if k == 'run':
            c['runs'] += 1; c['run_digest'].update(raw + b'\n')
            ok_line = 'Verification: OK' in [l.strip() for l in e['stdout'].splitlines()]
            if e['returncode'] == 0: c['exit0'] += 1
            else: c['nonzero'] += 1
            if (e['returncode'] == 0) != ok_line: c['disagree'] += 1
        elif k == 'marker':
            c['markers'] += 1; c['marker_digest'].update(raw + b'\n'); c['marker_positions'].append(c['runs'])
        else: c['malformed'] += 1
    return c

def report(path, offset, runs, markers=None, created=True):
    """One line saying whether the trace is complete, and why not when it is not.
    runs: {'written', 'not_written', 'digest'} as runs_of() takes them from s2v5.STEP6_TRACE, for the lines this run wrote.
    markers: None for a runner that writes no case lines, else {'written', 'not_written', 'digest', 'positions'}."""
    c = read(path, offset)
    if c['unreadable'] and created and not runs['written'] and not (markers and markers['written']):
        c['unreadable'] = None   # nothing was ever written, so no file is expected
    why = []
    if not created: why.append('the trace file could not be created')
    if c['unreadable']: why.append(f'the trace file could not be read back ({c["unreadable"]})')
    if runs['not_written']: why.append(f'{runs["not_written"]} OpenSSL run entries could not be written')
    if markers and markers['not_written']: why.append(f'{markers["not_written"]} case markers could not be written')
    if c['malformed']: why.append(f'{c["malformed"]} malformed lines')
    if not c['unreadable']:
        if c['runs'] != runs['written']: why.append(f'the file holds {c["runs"]} run entries where {runs["written"]} were written')
        elif c['run_digest'].hexdigest() != runs['digest']: why.append('the run entries differ from those written, in content or order')
        if markers is None:
            if c['markers']: why.append(f'{c["markers"]} case markers from another writer')
        elif c['markers'] != markers['written']: why.append(f'the file holds {c["markers"]} case markers where {markers["written"]} were written')
        elif c['marker_digest'].hexdigest() != markers['digest']: why.append('the case markers differ from those written, in content or order')
        elif c['marker_positions'] != markers['positions']: why.append('a case marker stands among the wrong runs')
    counts = (f'{c["runs"]} OpenSSL runs ({c["exit0"]} exit 0, {c["nonzero"]} nonzero, {c["disagree"]} exit and message disagreements)'
              + (f', {c["markers"]} case markers' if markers is not None else ''))
    return ('step 6 trace: complete, ' + counts) if not why else ('step 6 trace: INCOMPLETE, ' + '; '.join(why) + '. Read back: ' + counts)

def runs_of(state):
    """The run record of s2v5.STEP6_TRACE as report() takes it. Its counts and digest cover every line the process has written,
    so a runner uses it only when the process traced to this one file from its start."""
    return {'written': state['written'], 'not_written': state['not_written'], 'digest': state['digest'].hexdigest()}

def record(path, offset, runs, markers=None, created=True):
    """report(), plus the writers' commitments kept in path + '.commitments.json'. Returns the same line as report()."""
    line = report(path, offset, runs, markers, created)
    try:
        with open(path + '.commitments.json', 'w') as f:
            json.dump({'trace': path.replace('\\', '/').split('/')[-1], 'offset': offset, 'created': created, 'runs': runs, 'markers': markers,
                       'verdict': line}, f, indent=1)
            f.write('\n')
    except Exception: pass   # research evidence only: a record that cannot be written changes nothing
    return line

def recheck(path):
    """(verdict now, verdict recorded) for an archived trace and its commitments record"""
    c = json.load(open(path + '.commitments.json'))
    return report(path, c['offset'], c['runs'], c['markers'], c['created']), c['verdict']

if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--recheck':
        now, then = recheck(sys.argv[2]); print(now); print('same verdict as recorded' if now == then else f'DIFFERENT from the recorded verdict: {then}')
        sys.exit(0 if now == then else 1)
    if len(sys.argv) != 2: print('usage: python3 trace14.py FILE | --recheck FILE'); sys.exit(2)
    c = read(sys.argv[1])
    if c['unreadable']: print(f'cannot read {sys.argv[1]}: {c["unreadable"]}'); sys.exit(1)
    print(f'{c["runs"]} OpenSSL runs ({c["exit0"]} exit 0, {c["nonzero"]} nonzero, {c["disagree"]} exit and message disagreements), '
          f'{c["markers"]} case markers, {c["malformed"]} malformed lines. Form only: completeness needs what the writers recorded.')
    sys.exit(1 if c['malformed'] else 0)
