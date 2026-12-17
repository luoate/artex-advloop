# ARTEX AdvLoop 常用命令入口（Windows 请使用 .bat / scripts/*.ps1）
PY ?= .venv/bin/python

.PHONY: preflight bootstrap up down status test config-check validate-compose smoke release

preflight:
	$(PY) -m advloop preflight

bootstrap:
	$(PY) -m advloop bootstrap

up:
	$(PY) -m advloop up

down:
	$(PY) -m advloop down

status:
	$(PY) -m advloop status

test:
	$(PY) -m pytest -q

config-check:
	$(PY) -m project_config check

validate-compose:
	bash scripts/validate-compose.sh

smoke:
	$(PY) -m advloop smoke

release:
	$(PY) -m advloop release
