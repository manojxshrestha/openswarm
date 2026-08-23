# Swarm test targets.
.PHONY: test bash-test

# Unit + integration suite (server).
test:
	cd server && pytest -q

# Bash regression tests (pipeline, gates, scope, deepthink, skip logging).
bash-test:
	@for t in scripts/tests/*.sh; do echo "== $$t"; bash "$$t" || exit 1; done

