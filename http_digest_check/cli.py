import argparse
import json
import sys
from .message import MessageError, parse_message
from .digest import check_message

def main(argv=None, stdout=None, stderr=None, opener=open):
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr
    parser = argparse.ArgumentParser(prog='http-digest-check')
    parser.add_argument('file')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--strict', action='store_true')
    parser.add_argument('--head', action='store_true')
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 0 if exc.code == 0 else 2
    name = json.dumps(args.file, ensure_ascii=True)
    try:
        with opener(args.file, 'rb') as f:
            msg = parse_message(f.read(16777217))
    except (OSError, MessageError) as exc:
        reason = 'cannot read file' if isinstance(exc, OSError) else str(exc)
        stderr.write('http-digest-check: error: %s: %s\n' % (name, reason))
        return 2
    findings = check_message(msg, strict=args.strict, head=args.head)
    counts = {severity: sum(f.severity == severity for f in findings) for severity in ('error', 'warning', 'info')}
    verdict = 'fail' if counts['error'] else 'pass'
    if args.json:
        report = {'body_bytes': len(msg.body), 'counts': counts, 'file': args.file, 'findings': [f._asdict() for f in findings], 'kind': msg.kind, 'verdict': verdict}
        stdout.write(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + '\n')
    else:
        for f in findings:
            where = f.field or 'message'
            if f.key is not None: where += ' ' + f.key
            stdout.write('%s: %s: %s: %s\n' % (f.severity, f.code, where, f.message))
        stdout.write('%s: %s (%d errors, %d warnings, %d info)\n' % (name, verdict.upper(), counts['error'], counts['warning'], counts['info']))
    return 1 if counts['error'] else 0

if __name__ == '__main__':
    sys.exit(main())
