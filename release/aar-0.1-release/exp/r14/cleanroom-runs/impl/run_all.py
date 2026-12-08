"""Run every blind input and write <out_dir>/<vector>.json (default blind6 -> results6). Validate against the result schema.

Usage: python3 impl/run_all.py [blind_dir] [out_dir]
"""
import glob
import json
import os
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import verifier  # noqa: E402


def main():
    import jsonschema
    schema = json.load(open(os.path.join(ROOT, 'schemas', 'result.schema.json')))
    val = jsonschema.Draft202012Validator(schema)
    blind_dir = sys.argv[1] if len(sys.argv) > 1 else 'blind6'
    out_dir = sys.argv[2] if len(sys.argv) > 2 else 'results6'
    os.makedirs(os.path.join(ROOT, out_dir), exist_ok=True)
    files = sorted(glob.glob(os.path.join(ROOT, blind_dir, '*.json')))
    written = valid = 0
    for f in files:
        b = json.load(open(f, encoding='utf-8'))
        vid = b['vector']
        try:
            res = verifier.evaluate(b['documents'], b['context'])
        except Exception:
            print('ERROR', vid)
            traceback.print_exc()
            continue
        with open(os.path.join(ROOT, out_dir, vid + '.json'), 'w', encoding='utf-8') as fh:
            json.dump(res, fh, indent=1, sort_keys=True, ensure_ascii=False)
            fh.write('\n')
        written += 1
        errs = list(val.iter_errors(res))
        if errs:
            print('SCHEMA', vid, [e.message[:200] for e in errs[:3]])
        else:
            valid += 1
    print('written', written, 'schema-valid', valid, 'of', len(files))


if __name__ == '__main__':
    main()
