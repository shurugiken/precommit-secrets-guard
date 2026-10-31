import json
from pathlib import Path
import subprocess
from types import SimpleNamespace

import pytest
import guard


@pytest.mark.parametrize('mode,count,expected', [
    ('warn', 0, 0), ('warn', 2, 0), ('enforce', 0, 0), ('enforce', 2, 1)])
def test_modes(tmp_path, capsys, mode, count, expected):
    log = tmp_path / 'findings.log'
    assert guard.check(tmp_path, mode, log, scanner=lambda *_: count) == expected
    assert f'findings={count}' in capsys.readouterr().out
    if count:
        assert set(json.loads(log.read_text())) == {'time', 'findings', 'mode'}
    else:
        assert not log.exists()


@pytest.mark.parametrize('mode,expected', [('warn', 0), ('enforce', 1)])
def test_scanner_error_is_withheld(tmp_path, capsys, mode, expected):
    def fail(*_):
        raise OSError('synthetic-' + 'private-value')
    assert guard.check(tmp_path, mode, tmp_path / 'log', scanner=fail) == expected
    assert 'private-value' not in capsys.readouterr().out


@pytest.mark.parametrize('code,report,ok', [
    (0, '0', True), (23, '2', True), (23, '0', False),
    (0, '1', False), (1, '0', False), (0, 'true', False), (0, 'bad', False)])
def test_scanner_contract(tmp_path, monkeypatch, code, report, ok):
    monkeypatch.setenv('GITLEAKS_CONFIG', 'untrusted')
    def runner(argv, **kwargs):
        assert '--staged' in argv and '--ignore-gitleaks-allow' in argv
        assert 'GITLEAKS_CONFIG' not in kwargs['env']
        Path(argv[argv.index('--report-path') + 1]).write_text(report)
        return SimpleNamespace(returncode=code, stdout=b'withheld', stderr=b'withheld')
    if ok:
        assert guard.scan(tmp_path, runner=runner) == json.loads(report)
    else:
        with pytest.raises(ValueError):
            guard.scan(tmp_path, runner=runner)


def test_chaining_runs_local_hook(tmp_path):
    subprocess.run(['git', '-c', 'core.hooksPath=', 'init', '-q', str(tmp_path)], check=True)
    hook = tmp_path / '.git' / 'hooks' / 'pre-commit'
    hook.write_bytes(b'#!/bin/sh\nexit 7\n')
    hook.chmod(0o755)
    assert guard.chain(tmp_path) == 7


def test_chain_missing(tmp_path):
    subprocess.run(['git', 'init', '-q', str(tmp_path)], check=True)
    assert guard.chain(tmp_path) == 0
