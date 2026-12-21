.PHONY: all c go python-check lab-up lab-down scan watch harden clean

all: c go

c:
	mkdir -p bin
	gcc -O2 -Wall -Wextra -o bin/portcheck shared/portcheck.c

go:
	mkdir -p bin
	cd offensive/fastscan && go build -o ../../bin/fastscan .

python-check:
	python3 -m py_compile offensive/scanner.py defensive/logwatch.py lab/fake_services.py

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

clean:
	rm -rf bin out
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
