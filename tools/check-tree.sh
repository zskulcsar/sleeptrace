#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail

fail() {
    printf '%s: %q\n' "$1" "$file" >&2
    exit 1
}

git ls-files -z --cached --others --exclude-standard |
while IFS= read -r -d '' file; do
    [[ -f $file && ! -L $file ]] || fail 'Expected a regular file'
    case "$file" in
        COPYING) continue ;;
        .gitignore|Makefile|.github/workflows/check.yml|tools/check-tree.sh|*.md) ;;
        pyproject.toml|src/sleeptrace/__init__.py|src/sleeptrace/session.py|tests/test_session.py) ;;
        src/sleeptrace/remote.py|src/sleeptrace/receiver.py|tests/test_remote.py) ;;
        src/sleeptrace/config.py|src/sleeptrace/linux.py|src/sleeptrace/capture.py|src/sleeptrace/pstore.py|src/sleeptrace/cli.py) ;;
        config/capture.conf.example|tests/test_capture.py) ;;
        src/sleeptrace/report.py|tests/test_report.py) ;;
        src/sleeptrace/profile.py) ;;
        src/sleeptrace/suspend.py|src/sleeptrace/systemd.py|src/sleeptrace/resume.sh) ;;
        systemd/systemd-suspend.service.d/90-sleeptrace.conf|systemd/sleeptrace-recover.service) ;;
        examples/resume-pair/run-0[12].remote.txt|examples/resume-pair/run-02.pstore.txt) ;;
        *) fail 'Review source before adding to allowlist' ;;
    esac
    grep -IFq 'SPDX-License-Identifier: GPL-2.0-only' -- "$file" || fail 'Missing license or binary file'
    if grep -Eiq 'BEGIN ([A-Z]+ )?PRIVATE KEY|/home/[a-z0-9_.-]+/|github_pat_[[:alnum:]_]{20,}|(api_key|password|token)[[:space:]]*=[[:space:]]*[^[:space:]]+' -- "$file"; then
        fail 'Review possible private data'
    fi
done
