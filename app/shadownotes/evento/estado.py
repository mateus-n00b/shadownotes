"""Estado da aplicação do evento: configuração, banco, adaptadores e relógio."""
from __future__ import annotations

import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Callable

from sqlalchemy.orm import Session

from ..comum.zkcli import ZkCliente
from . import db as m
from .config import ConfigEvento
from .regra import Parametros
from .servico import Recusado


@dataclass
class Estado:
    cfg: ConfigEvento
    sessoes: Any                       # sessionmaker
    aries: Any                         # AriesEvento | falso
    cadeia: Any | None                 # Cadeia | falso
    fhe: Any | None                    # ClienteFHE | falso
    zk: ZkCliente
    relogio: Callable[[], float] = time.time
    prm: Parametros = field(init=False)
    tarefas: dict = field(default_factory=dict)

    def __post_init__(self):
        self.prm = self.cfg.parametros()

    def agora(self) -> float:
        return self.relogio()

    @contextmanager
    def tx(self):
        """Transação curta. Recusas de leitura são gravadas mesmo com rollback."""
        s: Session = self.sessoes()
        try:
            yield s
            s.commit()
        except Recusado:
            s.rollback()
            recusas = s.info.pop("recusas", [])
            if recusas:
                t = self.agora()
                for r in recusas:
                    s.add(m.Recusa(em=t, **r))
                s.commit()
            raise
        except Exception:
            s.rollback()
            raise
        finally:
            s.close()
