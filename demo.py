"""Run an actual staged scan on a disposable synthetic repository."""
import argparse
from pathlib import Path
import subprocess
import tempfile
import guard


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--gitleaks', default='gitleaks')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temporary:
        repo = Path(temporary)
        def git(*argv):
            subprocess.run(['git', '-C', str(repo), '-c', 'core.hooksPath=.git/disabled-hooks',
                            *argv], check=True, capture_output=True)
        git('init', '-q')
        # This deliberately fake value exists only in the disposable fixture.
        fake = 'ghp_' + ('Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7cF0iL' + 'oR2u')
        (repo / 'fixture.txt').write_text('example = ' + fake + '\n')
        git('add', 'fixture.txt')
        for mode in ('warn', 'enforce'):
            code = guard.check(repo, mode, repo / 'findings.log', args.gitleaks)
            print(f'commit_exit={code}')


if __name__ == '__main__':
    main()
