.PHONY: all c go python-check test cobertura lint lab-up lab-down scan watch harden suricata-test clean

all: c python-check
	@if command -v go >/dev/null 2>&1; then $(MAKE) go; else echo "aviso: go não encontrado; pulando fastscan (instale com: sudo pacman -S go)"; fi

c:
	mkdir -p bin
	gcc -O2 -Wall -Wextra -o bin/portcheck shared/portcheck.c

go:
	mkdir -p bin
	cd offensive/fastscan && go build -o ../../bin/fastscan .

python-check:
	python3 -m compileall -q core modules integrations dashboard offensive defensive lab tests cyberlab.py

test:
	@if python3 -c "import pytest" 2>/dev/null; then python3 -m pytest -q; else echo "aviso: pytest não instalado; pulando testes Python (pip install pytest)"; fi
	@if command -v go >/dev/null 2>&1; then cd offensive/fastscan && go test ./...; else echo "aviso: go não encontrado; pulando go test"; fi

cobertura:
	@if python3 -c "import pytest_cov" 2>/dev/null; then python3 -m pytest -q --cov; else echo "aviso: pytest-cov não instalado; pip install pytest-cov"; fi

lint:
	@if command -v shellcheck >/dev/null 2>&1; then shellcheck defensive/harden.sh lab/setup.sh lab/stop.sh defensive/suricata/testar.sh; else echo "aviso: shellcheck não instalado; pulando"; fi
	@if command -v go >/dev/null 2>&1; then cd offensive/fastscan && go vet ./...; else echo "aviso: go não encontrado; pulando go vet"; fi
	@if command -v ruff >/dev/null 2>&1; then ruff check .; else echo "aviso: ruff não instalado; pulando"; fi
	@if command -v mypy >/dev/null 2>&1; then mypy; else echo "aviso: mypy não instalado; pulando"; fi
	$(MAKE) python-check

lab-up:
	./lab/setup.sh

lab-down:
	./lab/stop.sh

scan:
	mkdir -p out
	python3 offensive/scanner.py 127.0.0.1 -p 1-10000 --json out/scan-python.json

watch:
	python3 defensive/logwatch.py defensive/samples/auth.log

harden:
	./defensive/harden.sh

suricata-test:
	./defensive/suricata/testar.sh

clean:
	rm -rf bin out .pytest_cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
