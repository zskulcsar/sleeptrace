# SPDX-License-Identifier: GPL-2.0-only
.PHONY: check
check:
	cmp COPYING /usr/share/common-licenses/GPL-2
	bash -n tools/check-tree.sh
	shellcheck tools/check-tree.sh
	bash tools/check-tree.sh

COPYING:
	install -m 0644 /usr/share/common-licenses/GPL-2 $@
