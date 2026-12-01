.PHONY: test demo docker-build compose-up compose-down check-config check-retirement

PYTHON ?= python3
export PYTHONPATH := $(CURDIR)$(if $(PYTHONPATH),:$(PYTHONPATH))
# Local runs spill retirement lists here; the container uses the tmpfs path
# baked into config/discovery.json instead.
export DISCOVERY_RETENTION_DIR := $(CURDIR)/data/retirement

test:
	$(PYTHON) examples/verify_offline.py

demo:
	$(PYTHON) examples/run_demo.py

# Live checks for the disk-backed retirement rules (memory cap, per-interface
# isolation, disk fault defer/recovery, restart-from-empty). Assumes a service
# is already running, e.g. via `make compose-up` or `make demo --keep`.
check-retirement:
	$(PYTHON) examples/check_retirement.py --service-cmd $(PYTHON),-m,app

check-config:
	$(PYTHON) -m app --check-config

docker-build:
	docker compose build

compose-up:
	docker compose up --build -d
	docker compose ps

compose-down:
	docker compose down
