# root_bundle.c, the committed trust root table (root_table.h).
#   make check     fails when the table is stale against cacert.pem, then tests the generator
#   make generate  writes the table again
#   make size      what it costs in flash
PEM = ../../u64ctrl/ca/cacert.pem
GEN = PYTHONDONTWRITEBYTECODE=1 python3 gen_roots.py

.PHONY: check generate size
check:
	$(GEN) --check $(PEM) root_bundle.c
	PYTHONDONTWRITEBYTECODE=1 python3 gen_roots_test.py

generate:
	$(GEN) $(PEM) > root_bundle.c.tmp
	mv root_bundle.c.tmp root_bundle.c

size:
	@$(GEN) --size $(PEM)
