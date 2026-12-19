# SPDX-License-Identifier: GPL-2.0-only
.PHONY: check test fmt-py lint-py tc-py
test:
	PYTHONPATH=src python3 -m unittest discover -s tests -v $(TEST_ARGS)

fmt-py:
	ruff format src tests

lint-py:
	ruff format --check src tests
	ruff check src tests

tc-py:
	mypy --strict src tests

check: test
	cmp COPYING /usr/share/common-licenses/GPL-2
	bash -n tools/check-tree.sh
	shellcheck tools/check-tree.sh
	bash tools/check-tree.sh

COPYING:
	install -m 0644 /usr/share/common-licenses/GPL-2 $@
