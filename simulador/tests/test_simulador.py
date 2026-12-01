import contextlib
import io
import random
import unittest

from shadownotes_sim import cenarios
from shadownotes_sim import circuitos as C
from shadownotes_sim.cripto import H, Merkle, SnarkEmulado, Violacao, aleatorio
from shadownotes_sim.fhe import Federacao
from shadownotes_sim.regra import Item, Parametros, Registro, atualizar


def silencioso(func, *a, **k):
    with contextlib.redirect_stdout(io.StringIO()):
        return func(*a, **k)


class TestCenarios(unittest.TestCase):
    def test_jornada_completa(self):
        self.assertTrue(silencioso(cenarios.exemplo_proposta, 0))

    def test_ataques(self):
        self.assertTrue(silencioso(cenarios.ataques, 0))

    def test_evento_aleatorio(self):
        self.assertTrue(silencioso(cenarios.aleatorio_evento, 30, 2, 2, 3, 3))


class TestRegra(unittest.TestCase):
    def test_decaimento_proporcional(self):
        prm = Parametros.calibrar(P_dia=12)
        dia = Registro(1, "dia", d=1)
        for g in (300, 375, 450, 900):
            self.assertAlmostEqual((g - atualizar(g, dia, prm)) / g, prm.lam / 1000, delta=1 / g)

    def test_calibracao(self):
        prm = Parametros.calibrar(P_dia=12)
        g = 375
        for _ in range(12):
            g = atualizar(g, Registro(1, "p", pres=1, voto=1, beta=40), prm)
        g = atualizar(g, Registro(1, "dia", d=1), prm)
        self.assertLess(abs(g - 375), 3)

    def test_penalidade_e_teto(self):
        prm = Parametros()
        self.assertEqual(atualizar(990, Registro(1, "x", pres=1, voto=1, beta=1, itens=(Item(1, 1, 0),)), prm), 1000)
        self.assertEqual(atualizar(400, Registro(1, "x", pres=1, beta=5, itens=(Item(0, 0, 1),)), prm), 201)


class TestPredicado(unittest.TestCase):
    def setUp(self):
        self.snark = SnarkEmulado()
        self.arv = Merkle(10)
        self.sids = [aleatorio() for _ in range(7)]
        self.dados = [(random.Random(i).randint(0, 1000), aleatorio()) for i in range(7)]
        for sid, (g, s) in zip(self.sids, self.dados):
            self.arv.inserir(C.folha(g, s, H(sid)))

    def _provar(self, i, tau, sid=None):
        g, s = self.dados[i]
        irmaos, bits = self.arv.caminho(i)
        return self.snark.provar(C.PREDICADO, {"raiz": self.arv.raiz(), "tau": tau, "desafio": 1},
                                 {"g": g, "s": s, "sid": sid or self.sids[i], "irmaos": irmaos, "bits": bits})

    def test_limiar(self):
        for i, (g, _) in enumerate(self.dados):
            if g >= 300:
                self._provar(i, 300)
            else:
                with self.assertRaises(Violacao):
                    self._provar(i, 300)
            self._provar(i, g)                      # Γ ≥ Γ sempre vale
            if g > 0:
                with self.assertRaises(Violacao):
                    self._provar(i, g + 1)

    def test_sid_errado(self):
        with self.assertRaises(Violacao):
            self._provar(0, 0, sid=aleatorio())


class TestPresenca(unittest.TestCase):
    def setUp(self):
        self.m = silencioso(cenarios.Mundo, semente=5, nivel=-1)
        self.m.trace.nivel = -1
        self.a = silencioso(self.m.novo, "A", "informado", 350)
        srv = self.m.srv
        for pid, sess in (("P", "S1"), ("Q", "S2")):
            srv.criar_apresentacao(pid, sess, 1)
        self.j_ab = srv.abrir_janela("S1", [("P", "abertura")], 0, self.m.no)
        self.j_q = srv.abrir_janela("S2", [("Q", "abertura")], 0, self.m.no)
        self.j_enc = srv.abrir_janela("S1", [("P", "encerramento")], 900, self.m.no)

    def _ler(self, j, t, **kw):
        silencioso(self.a.ler_qr, j, t, **kw)

    def test_duas_janelas_distintas(self):
        self._ler(self.j_ab, 10)
        self._ler(self.j_enc, 910)
        self.assertIn(self.a.cid, self.m.srv.apresentacoes["P"].presentes())

    def test_mesma_janela_nao_conta(self):
        self._ler(self.j_ab, 10)
        self._ler(self.j_ab, 100)
        self.assertNotIn(self.a.cid, self.m.srv.apresentacoes["P"].presentes())

    def test_mudanca_de_sala_separa_as_leituras(self):
        from shadownotes_sim.atores import Rejeitado
        self._ler(self.j_ab, 10)
        with self.assertRaises(Rejeitado):
            self._ler(self.j_q, 20, confirmar_mudanca=True)       # deslocamento < Δ_min
        self._ler(self.j_q, 110, confirmar_mudanca=True)          # muda para S2
        self._ler(self.j_enc, 910, confirmar_mudanca=True)        # volta para S1
        self.assertNotIn(self.a.cid, self.m.srv.apresentacoes["P"].presentes())


class TestFederacao(unittest.TestCase):
    def test_soma_e_limiar(self):
        fed = Federacao("F", ["a", "b", "c", "d", "e"], 3)
        vals = [393, 359, 410, 250]
        total = fed.zero()
        for v in vals:
            total = total + fed.cifrar(v)
        for trio in (["a", "b", "c"], ["c", "d", "e"], ["a", "c", "e"]):
            self.assertEqual(fed.decifrar(total, [fed.parte(x) for x in trio]), sum(vals))
        self.assertEqual(fed.decifrar(fed.cifrar(7).vezes(3), [fed.parte(x) for x in "abc"]), 21)
        with self.assertRaises(Violacao):
            fed.decifrar(total, [fed.parte("a"), fed.parte("b")])

    def test_textos_de_uso_unico_diferem(self):
        fed = Federacao("F", ["a", "b", "c"], 2)
        self.assertNotEqual(fed.cifrar(393).hash(), fed.cifrar(393).hash())


if __name__ == "__main__":
    unittest.main()
