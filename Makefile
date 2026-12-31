TS = packages/typescript
.PHONY: generate check-generated test build check
generate:
	python3 scripts/generate.py
check-generated:
	python3 scripts/generate.py --check
test:
	PYTHONPATH=packages/python python3 -m unittest discover -s conformance -v
	cd $(TS) && npm run build
	node --test conformance/node.mjs conformance/vault.mjs conformance/op_cli.mjs
	go test ./...
	go test -tags keyring ./...
build: check-generated
	uv build packages/python --out-dir "$$PWD/dist"
	cd $(TS) && npm run build && npm pack --pack-destination ../../dist
check: check-generated test build
