.PHONY: install test all demo
install:
	pip install -e ".[dev]"
test:
	pytest
all:
	scripts/run_all.sh $(MODEL) $(WORKERS)
demo:
	evidenceshield compare data/generated/items/S001-a01.eml $(if $(MODEL),--model $(MODEL),)
