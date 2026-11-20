# SPDX-License-Identifier: MIT
PYTHON ?= python3
PREFIX ?= /usr
DESTDIR ?=
DISTDIR ?= dist

.PHONY: all check test check-semantic check-install install dist aur-local aur-release

all:
	$(PYTHON) scripts/package_stage.py verify

check test:
	$(PYTHON) -m unittest discover -s tests -p 'test_*.py' -v

# Pure/synthetic unit tests only; never enters a live application namespace.
check-semantic:
	$(PYTHON) -m unittest discover -s tests -p 'test_semantic*.py' -v

install: all
	$(PYTHON) scripts/package_stage.py install --destdir "$(DESTDIR)" --prefix "$(PREFIX)"

check-install:
	$(PYTHON) scripts/package_stage.py check-install

dist: all
	$(PYTHON) scripts/make_dist.py --output-dir "$(DISTDIR)"

aur-local: dist
	$(PYTHON) packaging/aur/generate.py --archive "$(DISTDIR)/arch-m2m-$$(cat VERSION).tar.gz" --output-dir "$(DISTDIR)/local-aur" --local

aur-release: all
	$(PYTHON) packaging/aur/generate.py --archive "$(DISTDIR)/arch-m2m-$$(cat VERSION).tar.gz" --output-dir "$(DISTDIR)/aur-release" --source-url "$(SOURCE_URL)" --project-url "$(PROJECT_URL)" --maintainer "$(MAINTAINER)"
