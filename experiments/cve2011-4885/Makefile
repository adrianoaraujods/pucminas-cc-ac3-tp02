# Atalhos do experimento CVE-2011-4885.
#
#   make build     constrói as duas imagens
#   make check     confere o mapeamento de P-cores/E-cores
#   make quick     piloto curto (≈ 5 min)
#   make main      matriz principal (7 topologias × 6 intensidades × 3 reps)
#   make fix       correção 5.3.8 vs 5.3.9 (conexões e taxa)
#   make analyze   agrega e gera figuras
#   make all       calibração + main + fix + análise
#   make clean     remove resultados gerados

PYTHON ?= python3
DOCKER ?= docker
REPS ?= 3
DURATION ?= 15

.PHONY: build check quick main fix analyze figures all clean

build:
	cd docker && $(DOCKER) build --build-arg PHP_VERSION=5.3.8 -t php538-apache .
	cd docker && $(DOCKER) build --build-arg PHP_VERSION=5.3.9 -t php539-apache .

check:
	cd harness && $(PYTHON) check_env.py

quick:
	cd harness && $(PYTHON) run_matrix.py --stage quick
	cd harness && $(PYTHON) analyze.py

main:
	cd harness && $(PYTHON) run_matrix.py --stage main --reps $(REPS) --duration $(DURATION)

fix:
	cd harness && $(PYTHON) run_matrix.py --stage fix --reps $(REPS) --duration $(DURATION)
	cd harness && $(PYTHON) run_matrix.py --stage fix_rate --reps $(REPS) --duration $(DURATION)

analyze:
	cd harness && $(PYTHON) analyze.py

figures: analyze
	mkdir -p ../../article/figures
	cp results/figures/*.pdf results/figures/*.png ../../article/figures/

all:
	cd harness && $(PYTHON) run_matrix.py --stage calibration
	cd harness && $(PYTHON) run_matrix.py --stage main --reps $(REPS) --duration $(DURATION)
	cd harness && $(PYTHON) run_matrix.py --stage fix --reps $(REPS) --duration $(DURATION)
	cd harness && $(PYTHON) run_matrix.py --stage fix_rate --reps $(REPS) --duration $(DURATION)
	cd harness && $(PYTHON) analyze.py

clean:
	rm -rf results/raw results/figures results/*.csv
