# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: 2026 Steve Osoro
#
# Apply / revert the two upstream Cowrie patches, link our output plugins,
# install the policy_engine package, run tests.

REPO_ROOT     := $(abspath $(CURDIR))
COWRIE_DIR    := $(REPO_ROOT)/cowrie
PATCHES_DIR   := $(REPO_ROOT)/patches
PLUGINS_DIR   := $(REPO_ROOT)/cowrie_plugins/cowrie/output
COWRIE_OUTPUT := $(COWRIE_DIR)/src/cowrie/output

PATCHES := \
	$(PATCHES_DIR)/01-hassh-on-transport.patch \
	$(PATCHES_DIR)/02-policy-engine-hooks.patch \
	$(PATCHES_DIR)/03-phase2-persona-and-meminfo.patch

PLUGIN_FILES := policy_decisions.py policy_errors.py policy_engine_observer.py

PYTHON ?= python3
PIP    ?= $(PYTHON) -m pip

.PHONY: help install uninstall patch unpatch link unlink pip-install pip-uninstall test test-cowrie lint clean check-cowrie

help:
	@echo "Targets:"
	@echo "  make install      Apply patches, link plugins, pip install policy_engine"
	@echo "  make uninstall    Reverse everything: pip uninstall, unlink plugins, revert patches"
	@echo "  make test         Run pytest tests/"
	@echo "  make test-cowrie  Run upstream Cowrie tests inside cowrie/ submodule"
	@echo "  make patch        Apply both patches (does not install package or link plugins)"
	@echo "  make unpatch      Revert both patches"
	@echo "  make link         Symlink output plugins into Cowrie tree"
	@echo "  make unlink       Remove plugin symlinks"
	@echo "  make check-cowrie Verify cowrie submodule is at the pinned commit"
	@echo "  make clean        Remove pycache, build, and coverage artefacts"

# ----- top-level orchestration -------------------------------------------

install: check-cowrie patch link pip-install
	@echo "Phase 1 install complete."
	@echo "Add the sections from etc/cowrie.cfg.policy.example to your cowrie.cfg to enable."

uninstall: pip-uninstall unlink unpatch
	@echo "Phase 1 uninstall complete."
	@echo "Verify the submodule is clean: git -C cowrie status"

# ----- patches -----------------------------------------------------------

patch:
	@set -e; for p in $(PATCHES); do \
		echo "Applying $$p"; \
		git -C $(COWRIE_DIR) apply --check "$$p" || { echo "Patch already applied or conflict: $$p"; exit 1; }; \
		git -C $(COWRIE_DIR) apply "$$p"; \
	done

# Reverse the patch list manually so we don't depend on GNU coreutils' tac
# (macOS lacks it; both `tail -r` and `tac` would work, but enumerating is
# more portable and clearer).
REVERSE_PATCHES := \
	$(PATCHES_DIR)/03-phase2-persona-and-meminfo.patch \
	$(PATCHES_DIR)/02-policy-engine-hooks.patch \
	$(PATCHES_DIR)/01-hassh-on-transport.patch

unpatch:
	@set -e; for p in $(REVERSE_PATCHES); do \
		if git -C $(COWRIE_DIR) apply --check -R "$$p" 2>/dev/null; then \
			echo "Reverting $$p"; \
			git -C $(COWRIE_DIR) apply -R "$$p"; \
		else \
			echo "Skipping (not applied): $$p"; \
		fi; \
	done

# ----- plugin symlinks ---------------------------------------------------

link:
	@set -e; for f in $(PLUGIN_FILES); do \
		src="$(PLUGINS_DIR)/$$f"; \
		dst="$(COWRIE_OUTPUT)/$$f"; \
		if [ -e "$$dst" ] && [ ! -L "$$dst" ]; then \
			echo "Refusing to overwrite non-symlink: $$dst"; exit 1; \
		fi; \
		ln -sf "$$src" "$$dst"; \
		echo "Linked $$dst -> $$src"; \
	done

unlink:
	@set -e; for f in $(PLUGIN_FILES); do \
		dst="$(COWRIE_OUTPUT)/$$f"; \
		if [ -L "$$dst" ]; then \
			rm "$$dst"; \
			echo "Unlinked $$dst"; \
		fi; \
	done

# ----- python package ----------------------------------------------------

pip-install:
	$(PIP) install -e "$(REPO_ROOT)"

pip-uninstall:
	$(PIP) uninstall -y policy_engine || true

# ----- tests -------------------------------------------------------------

test:
	$(PYTHON) -m pytest tests/

test-cowrie:
	cd $(COWRIE_DIR) && $(PYTHON) -m pytest src/cowrie/test/

# ----- sanity ------------------------------------------------------------

# Refuse to touch the submodule unless it's at the pin we inspected.
EXPECTED_COWRIE_SHA := 3a66dd2d3a948097d72a429b789a32fc71714e10

check-cowrie:
	@actual=$$(git -C $(COWRIE_DIR) rev-parse HEAD); \
	if [ "$$actual" != "$(EXPECTED_COWRIE_SHA)" ]; then \
		echo "Cowrie submodule is at $$actual, expected $(EXPECTED_COWRIE_SHA)."; \
		echo "Run: git submodule update --init --recursive"; \
		echo "Or update DEVIATIONS.md + EXPECTED_COWRIE_SHA before proceeding."; \
		exit 1; \
	fi

clean:
	find . -path ./cowrie -prune -o -name '__pycache__' -print -exec rm -rf {} + 2>/dev/null || true
	rm -rf build dist *.egg-info .pytest_cache .coverage htmlcov
