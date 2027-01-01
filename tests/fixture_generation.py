"""Run the artifact-writing portion against test-owned offline input."""

import tempfile
from pathlib import Path
from unittest.mock import patch


def generate_fixture(core, argv):
    if not {'--offline', '--no-contracts'}.intersection(argv) or {'-n', '--dry-run'}.intersection(argv):
        return core.main(argv)

    scratch = Path(tempfile.gettempdir()).resolve()
    for option in ('--config', '--accounts', '--out'):
        if option == '--out' and option not in argv:
            continue
        value = Path(argv[argv.index(option) + 1]).resolve()
        if not value.is_relative_to(scratch):
            raise AssertionError(f'{option} must be a temporary test fixture')
    # This is an in-process test double. Real CLI/GUI/EXE entry points use the
    # unpatched gate and never accept a contract fixture as publication evidence.
    with patch.object(core, '_requires_current_generation_contract', return_value=False):
        if '--fixture-current-web-page' in argv:
            # Use a deterministic observation window only for temporary, offline fixtures.
            import datetime
            assert '--offline' in argv
            argv = [a for a in argv if a != '--fixture-current-web-page']
            start = datetime.datetime.fromisoformat('2026-12-04T00:00:00+00:00').timestamp()
            with patch.object(core.time, 'time', return_value=start):
                return core.main([*argv, '--no-live-model-audit'])
        return core.main([*argv, '--no-live-model-audit'])


if __name__ == '__main__':
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import cpa_account_injector as core

    try:
        raise SystemExit(generate_fixture(core, sys.argv[1:]))
    except core.InjectorError as exc:
        print(f'[错误] {exc}', file=sys.stderr)
        raise SystemExit(2) from None
