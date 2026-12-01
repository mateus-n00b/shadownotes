"""Serviço FHE da federação (piloto).

Emula, num único processo, os n membros da federação: cada membro tem a sua
parte da chave secreta e só o conjunto completo decifra (multiparty BFV do
OpenFHE, n-de-n). A chave pública conjunta cifra as reputações no encerramento
do evento; um evento federado soma textos cifrados e pede a decifração do
agregado.

Backends:
- ``openfhe``: BFV-RNS multiparty (OpenFHE >= 1.2, binding openfhe-python).
- ``emulado``: máscara aditiva PRF mod t, só para testes sem o OpenFHE.
  NÃO é criptografia homomórfica de verdade.

Executar: ``uvicorn servico:app --port 8300`` (variáveis FHE_DIR, FHE_MEMBROS,
FHE_BACKEND, FHE_FEDERACAO).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException

# O OpenFHE usa OpenMP; chamado de threads do pool do FastAPI ele trava.
# As rotas são async (rodam na thread do laço) e o OpenMP fica com uma thread.
os.environ.setdefault("OMP_NUM_THREADS", "1")
from pydantic import BaseModel, Field

T = 65537  # módulo do texto claro (BFV)


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class BackendOpenFHE:
    nome = "openfhe"

    def __init__(self, pasta: Path, n: int):
        import openfhe as o

        self.o = o
        self.n = n
        pasta.mkdir(parents=True, exist_ok=True)
        cc_arq, pk_arq = pasta / "cc.bin", pasta / "pk.bin"
        if cc_arq.exists():
            self.cc, ok = o.DeserializeCryptoContext(str(cc_arq), o.BINARY)
            self._habilitar()
            self.pk, ok2 = o.DeserializePublicKey(str(pk_arq), o.BINARY)
            self.sks = []
            for i in range(n):
                sk, ok3 = o.DeserializePrivateKey(str(pasta / f"membro{i}.sk"), o.BINARY)
                self.sks.append(sk)
            if not (ok and ok2):
                raise RuntimeError("falha ao carregar as chaves da federação")
            return
        p = o.CCParamsBFVRNS()
        p.SetPlaintextModulus(T)
        p.SetMultiplicativeDepth(0)
        p.SetSecurityLevel(o.SecurityLevel.HEStd_128_classic)
        self.cc = o.GenCryptoContext(p)
        self._habilitar()
        # geração conjunta: cada membro recebe a chave pública parcial do anterior
        kp = self.cc.KeyGen()
        self.sks = [kp.secretKey]
        for _ in range(1, n):
            kp = self.cc.MultipartyKeyGen(kp.publicKey)
            self.sks.append(kp.secretKey)
        self.pk = kp.publicKey
        o.SerializeToFile(str(cc_arq), self.cc, o.BINARY)
        o.SerializeToFile(str(pk_arq), self.pk, o.BINARY)
        for i, sk in enumerate(self.sks):
            o.SerializeToFile(str(pasta / f"membro{i}.sk"), sk, o.BINARY)

    def _habilitar(self):
        f = self.o.PKESchemeFeature
        for x in (f.PKE, f.KEYSWITCH, f.LEVELEDSHE, f.MULTIPARTY):
            self.cc.Enable(x)

    def info(self) -> dict:
        return {"esquema": "BFV-RNS multiparty", "N": self.cc.GetRingDimension(), "t": T,
                "seguranca": "HEStd_128_classic", "chave_publica_sha256": _sha(self._ser(self.pk))}

    def _ser(self, obj) -> bytes:
        s = self.o.Serialize(obj, self.o.BINARY)
        return s if isinstance(s, bytes) else s.encode("latin-1")

    def _des(self, b: bytes):
        ct = self.o.DeserializeCiphertextString(b, self.o.BINARY)
        return ct[0] if isinstance(ct, tuple) else ct

    def cifrar(self, v: int) -> bytes:
        return self._ser(self.cc.Encrypt(self.pk, self.cc.MakePackedPlaintext([v])))

    def zero(self) -> bytes:
        return self.cifrar(0)

    def somar(self, cts: list[bytes]) -> bytes:
        total = self._des(cts[0])
        for c in cts[1:]:
            total = self.cc.EvalAdd(total, self._des(c))
        return self._ser(total)

    def parcial(self, i: int, ct: bytes):
        c = self._des(ct)
        if i == 0:
            return self.cc.MultipartyDecryptLead([c], self.sks[0])[0]
        return self.cc.MultipartyDecryptMain([c], self.sks[i])[0]

    def fundir(self, parciais) -> int:
        pt = self.cc.MultipartyDecryptFusion(parciais)
        pt.SetLength(1)
        v = pt.GetPackedValue()[0]
        return v % T


class BackendEmulado:
    """Máscara PRF aditiva: ct = (nonces, m), m = v + Σ_i PRF(sk_i, nonce) mod t."""

    nome = "emulado"

    def __init__(self, pasta: Path | None, n: int):
        self.n = n
        self.sks = [secrets.token_bytes(32) for _ in range(n)]
        if pasta:
            pasta.mkdir(parents=True, exist_ok=True)
            arq = pasta / "emulado.json"
            if arq.exists():
                self.sks = [bytes.fromhex(x) for x in json.loads(arq.read_text())]
            else:
                arq.write_text(json.dumps([k.hex() for k in self.sks]))

    def info(self) -> dict:
        return {"esquema": "EMULADO (máscara PRF aditiva, sem segurança)", "N": 0, "t": T,
                "seguranca": "nenhuma", "chave_publica_sha256": _sha(b"".join(self.sks))}

    def _prf(self, i: int, nonce: str) -> int:
        return int.from_bytes(hmac.new(self.sks[i], nonce.encode(), "sha256").digest()[:8], "big") % T

    def cifrar(self, v: int) -> bytes:
        nonce = secrets.token_hex(16)
        m = (v + sum(self._prf(i, nonce) for i in range(self.n))) % T
        # preenchimento para um tamanho próximo do real não é necessário nos testes
        return json.dumps({"n": [nonce], "m": m}).encode()

    def zero(self) -> bytes:
        return self.cifrar(0)

    def somar(self, cts: list[bytes]) -> bytes:
        ds = [json.loads(c) for c in cts]
        return json.dumps({"n": sum((d["n"] for d in ds), []), "m": sum(d["m"] for d in ds) % T}).encode()

    def parcial(self, i: int, ct: bytes):
        d = json.loads(ct)
        return sum(self._prf(i, x) for x in d["n"]) % T, d["m"]

    def fundir(self, parciais) -> int:
        m = parciais[0][1]
        return (m - sum(p[0] for p in parciais)) % T


def criar_backend(nome: str, pasta: Path | None, n: int):
    if nome == "openfhe":
        return BackendOpenFHE(pasta or Path("/dados"), n)
    if nome == "emulado":
        return BackendEmulado(pasta, n)
    try:  # automático
        return BackendOpenFHE(pasta or Path("/dados"), n)
    except ImportError:
        return BackendEmulado(pasta, n)


# ---------------------------------------------------------------- API HTTP

class CifrarReq(BaseModel):
    valor: int = Field(ge=0, lt=T)


class SomarReq(BaseModel):
    cts: list[str] = Field(min_length=1, max_length=10_000)


class DecifrarReq(BaseModel):
    ct: str
    membros: list[int] = Field(description="membros que consentem com a decifração; precisam ser todos (n-de-n)")


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _deb64(s: str) -> bytes:
    try:
        return base64.b64decode(s, validate=True)
    except Exception:
        raise HTTPException(400, "texto cifrado não está em base64")


def criar_app(backend=None, federacao: str | None = None) -> FastAPI:
    n = int(os.environ.get("FHE_MEMBROS", "3"))
    be = backend or criar_backend(os.environ.get("FHE_BACKEND", "auto"),
                                  Path(os.environ["FHE_DIR"]) if os.environ.get("FHE_DIR") else None, n)
    nome_fed = federacao or os.environ.get("FHE_FEDERACAO", "federacao-sbrc")
    app = FastAPI(title="ShadowNotes · serviço FHE da federação", version="1.0")

    @app.get("/saude")
    async def saude():
        return {"ok": True, "backend": be.nome}

    @app.get("/federacao")
    async def federacao_info():
        return {"federacao": nome_fed, "membros": be.n, "limiar": be.n, "backend": be.nome, **be.info()}

    @app.post("/cifrar")
    async def cifrar(req: CifrarReq):
        t0 = time.perf_counter()
        ct = be.cifrar(req.valor)
        return {"ct": _b64(ct), "hash_ct": _sha(ct), "bytes": len(ct),
                "ms": round((time.perf_counter() - t0) * 1000, 2)}

    @app.post("/somar")
    async def somar(req: SomarReq):
        t0 = time.perf_counter()
        ct = be.somar([_deb64(c) for c in req.cts])
        return {"ct": _b64(ct), "hash_ct": _sha(ct), "parcelas": len(req.cts),
                "ms": round((time.perf_counter() - t0) * 1000, 2)}

    @app.post("/decifrar")
    async def decifrar(req: DecifrarReq):
        if sorted(set(req.membros)) != list(range(be.n)):
            raise HTTPException(403, f"decifração exige o consentimento dos {be.n} membros (n-de-n)")
        t0 = time.perf_counter()
        ct = _deb64(req.ct)
        parciais = [be.parcial(i, ct) for i in range(be.n)]
        v = be.fundir(parciais)
        return {"valor": v, "ms": round((time.perf_counter() - t0) * 1000, 2)}

    @app.get("/hash")
    async def hash_doc():
        return {"hash_ct": "sha256 dos bytes serializados do texto cifrado (hex)"}

    return app


app = criar_app() if os.environ.get("FHE_AUTOSTART", "1") == "1" else None
