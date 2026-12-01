"""Configuração do servidor do evento (variáveis de ambiente com prefixo SN_)."""
from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

from ..comum.zkcli import RAIZ_APP
from .regra import Parametros


class ConfigEvento(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SN_", env_file=".env", extra="ignore")

    evento_id: str = "pgcomp-2026-piloto"
    evento_nome: str = "Seminário PGCOMP 2026 (piloto ShadowNotes)"
    portal_url: str = "http://localhost:8100"
    banco: str = f"sqlite:///{RAIZ_APP / 'dados' / 'evento.db'}"

    # segredos (troque em produção; o .env.example traz valores de desenvolvimento)
    segredo_sessao: str = "dev-sessao-troque-0123456789abcdef0123456789"
    segredo_inscricao: str = "dev-inscricao-troque-0123456789abcdef012345"
    chave_organizador: str = "dev-organizador"
    segredo_webhook: str = "dev-webhook"

    inscricao_iss: str = "inscricao.pgcomp"
    inscricao_validade_s: int = 7 * 24 * 3600

    # ACA-Py do evento (emissor e verificador)
    acapy_admin: str = "http://localhost:8131"
    acapy_api_key: str = "dev-acapy-evento"

    # contrato global de reputação (Anvil no piloto)
    rpc_url: str = "http://localhost:8545"
    implantacao: Path = RAIZ_APP / "dados" / "implantacao.json"
    # contas de teste padrão do Anvil (#1 emissor do evento, #2 verificador de outro evento)
    chave_emissor: str = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
    chave_verificador: str = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"

    # serviço FHE da federação ("" desliga a cifração opcional)
    fhe_url: str = "http://localhost:8300"
    federacao: str = "federacao-sbrc"
    n_cifradas: int = 2
    min_votantes_federado: int = 3

    zk_script: Path = RAIZ_APP / "zk" / "zk.js"
    zk_build: Path = RAIZ_APP / "circuits" / "build"
    profundidade_merkle: int = 10

    creddef_tag: str = ""          # padrão: o evento_id
    valida_ate: int = 20271231
    decaimento: str = "trabalho"   # "trabalho" (uma unidade por bloco e ordem) ou "dia"
    p_dia: int = 4                 # apresentações por dia (só calibra λ no decaimento por dia)
    tau: int = 300
    tick_s: float = 2.0            # período do laço que fecha janelas e apresentações

    # tempos da presença (padrão da proposta; a demonstração usa valores curtos)
    janela_s: int = 120
    janela_surpresa_s: int = 60
    rot_min_s: int = 30
    rot_max_s: int = 60
    desloc_min_s: int = 90

    def parametros(self) -> Parametros:
        return Parametros.calibrar(self.p_dia, tau=self.tau, decaimento=self.decaimento, janela=self.janela_s,
                                   janela_surpresa=self.janela_surpresa_s, rot_min=self.rot_min_s,
                                   rot_max=self.rot_max_s, desloc_min=self.desloc_min_s)
