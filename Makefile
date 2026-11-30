.PHONY: test build package verify
test:
	python3 scripts/engineering.py fast
build:
	python3 scripts/build-local.py build
package: build
	python3 scripts/build-local.py package
	python3 scripts/build-local.py verify
verify:
	python3 scripts/build-local.py verify
