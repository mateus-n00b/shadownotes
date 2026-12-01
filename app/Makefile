# ShadowNotes · piloto local. `make ajuda` lista os alvos.
SHELL := /bin/bash
UV := env -u VIRTUAL_ENV uv

.PHONY: ajuda ledger deps circuito contratos fhe-imagem did infra anvil implantar evento carteira \
        demo test test-integracao down limpar

ajuda:
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*## / → /'

deps: ## dependências Python (uv) e do helper ZK (npm)
	$(UV) sync
	cd zk && npm install --no-audit --no-fund

circuito: ## compila o circuito de predicado e gera o verificador Solidity
	bash circuits/build.sh

contratos: ## compila e testa os contratos (Foundry)
	cd contracts && forge build && forge test

fhe-imagem: ## imagem do serviço FHE (requer bbyor-node:dev)
	docker build -t shadownotes-fhe:dev fhe

did: ## registra o DID do evento na von-network
	bash scripts/registrar_did.sh

ledger: ## sobe a von-network própria do ShadowNotes (http://localhost:9010)
	docker-compose up -d von-nos von-web
	@echo "aguardando o ledger..."; until curl -fs localhost:9010/status 2>/dev/null | grep -q '"ready": true'; do sleep 2; done; echo ok

infra: ledger did ## sobe ledger, ACA-Py do evento e das carteiras e o serviço FHE
	docker-compose up -d
	@echo "aguardando os agentes..."; for p in 8131 8231; do \
	  until curl -fs localhost:$$p/status/live >/dev/null 2>&1; do sleep 1; done; done; echo ok

anvil: ## rede EVM local em segundo plano (porta 8545)
	@mkdir -p dados; if ! curl -fs -X POST -H 'Content-Type: application/json' \
	  --data '{"jsonrpc":"2.0","method":"eth_chainId","id":1}' localhost:8545 >/dev/null; then \
	  nohup anvil --port 8545 --silent > dados/anvil.log 2>&1 & echo $$! > dados/anvil.pid; sleep 1; fi; echo "anvil ok"

implantar: anvil ## implanta o contrato e autoriza o emissor (grava dados/implantacao.json)
	$(UV) run shadownotes-implantar --did "did:sov:$$(curl -fs -H 'X-API-Key: dev-acapy-evento' \
	  localhost:8131/wallet/did/public | python3 -c 'import sys,json;print(json.load(sys.stdin)["result"]["did"])')"

evento: ## servidor do evento em http://localhost:8100
	$(UV) run shadownotes-evento

carteira: ## carteira em nuvem em http://localhost:8200
	$(UV) run shadownotes-carteira

demo: ## jornada completa contra a infraestrutura real (evento e carteira rodando)
	$(UV) run python scripts/demo.py

test: ## testes sem infraestrutura (adaptadores falsos, ZK real)
	$(UV) run pytest -q

test-integracao: ## testes contra ACA-Py, von-network, Anvil e FHE reais
	$(UV) run pytest -q -m integracao

down: ## derruba os containers e o Anvil
	docker-compose down
	-@[ -f dados/anvil.pid ] && kill $$(cat dados/anvil.pid) 2>/dev/null; rm -f dados/anvil.pid

limpar: down ## apaga os volumes dos agentes, os bancos e a implantação
	docker-compose down -v
	rm -f dados/*.db dados/*.db-wal dados/*.db-shm dados/implantacao.json dados/anvil.log
