# SPDX-License-Identifier: GPL-2.0-only
.PHONY: check test fmt-py lint-py tc-py verify-units
test:
	PYTHONPATH=src python3 -m unittest discover -s tests -v $(TEST_ARGS)

fmt-py:
	ruff format src tests

lint-py:
	ruff format --check src tests
	ruff check src tests

tc-py:
	mypy --strict src tests

verify-units:
	SYSTEMD_UNIT_PATH="$(CURDIR)/systemd:/usr/lib/systemd/system" systemd-analyze verify --man=no systemd-suspend.service sleeptrace-recover.service

check: test
	cmp COPYING /usr/share/common-licenses/GPL-2
	bash -n tools/check-tree.sh
	bash -n src/sleeptrace/resume.sh
	shellcheck tools/check-tree.sh src/sleeptrace/resume.sh
	bash tools/check-tree.sh

COPYING:
	install -m 0644 /usr/share/common-licenses/GPL-2 $@
