"""Cliente do helper ZK em Node (zk/zk.js serve): Poseidon, Merkle e Groth16."""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

# Ordem do campo escalar da BN254 (r): folhas, sais e desafios vivem nele
P = 21888242871839275222246405745257275088548364400416034343698204186575808495617

RAIZ_APP = Path(__file__).resolve().parents[2]


class ErroZK(RuntimeError):
    pass


class ZkCliente:
    def __init__(self, script: Path | None = None, build_dir: Path | None = None):
        self.script = Path(script or RAIZ_APP / "zk" / "zk.js")
        self.build_dir = Path(build_dir or RAIZ_APP / "circuits" / "build")
        self._proc: asyncio.subprocess.Process | None = None
        self._trava = asyncio.Lock()
        self._id = 0

    async def _garantir(self):
        if self._proc is None or self._proc.returncode is not None:
            env = {**os.environ, "ZK_BUILD_DIR": str(self.build_dir)}
            self._proc = await asyncio.create_subprocess_exec(
                "node", str(self.script), "serve",
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                env=env, limit=8 * 1024 * 1024)

    async def chamar(self, op: str, **args):
        async with self._trava:
            await self._garantir()
            self._id += 1
            pedido = json.dumps({"id": self._id, "op": op, "args": args}) + "\n"
            self._proc.stdin.write(pedido.encode())
            await self._proc.stdin.drain()
            linha = await self._proc.stdout.readline()
            if not linha:
                raise ErroZK("helper ZK encerrou")
            resp = json.loads(linha)
            if not resp.get("ok"):
                raise ErroZK(resp.get("erro", "erro desconhecido"))
            return resp["valor"]

    async def poseidon(self, *xs: int) -> int:
        return int(await self.chamar("poseidon", entradas=[str(x) for x in xs]))

    async def merkle(self, folhas: list[int], profundidade: int = 10) -> tuple[int, list[dict]]:
        r = await self.chamar("merkle", folhas=[str(f) for f in folhas], profundidade=profundidade)
        return int(r["raiz"]), r["caminhos"]

    async def provar(self, entrada: dict) -> dict:
        return await self.chamar("provar", entrada={k: (v if isinstance(v, list) else str(v))
                                                    for k, v in entrada.items()})

    async def verificar(self, bruta: dict, sinais_publicos: list[str]) -> bool:
        return bool(await self.chamar("verificar", bruta=bruta, sinais_publicos=sinais_publicos))

    async def fechar(self):
        if self._proc and self._proc.returncode is None:
            self._proc.stdin.close()
            try:
                await asyncio.wait_for(self._proc.wait(), 5)
            except asyncio.TimeoutError:
                self._proc.kill()
