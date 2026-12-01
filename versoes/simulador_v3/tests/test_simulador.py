import contextlib
import io
import random
import unittest

from shadownotes_sim import cenarios
from shadownotes_sim import circuitos as C
from shadownotes_sim.cripto import H, Merkle, SnarkEmulado, Violacao, aleatorio
from shadownotes_sim.regra import Item, Parametros, Registro, atualizar


def silencioso(func, *a, **k):
    with contextlib.redirect_stdout(io.StringIO()):
        return func(*a, **k)


class TestCenarios(unittest.TestCase):
    def test_tabela_da_proposta_b1(self):
        self.assertTrue(silencioso(cenarios.exemplo_proposta, 0, "B1"))

    def test_tabela_da_proposta_b0(self):
        self.assertTrue(silencioso(cenarios.exemplo_proposta, 0, "B0"))

    def test_ataques(self):
        self.assertTrue(silencioso(cenarios.ataques, 0))

    def test_evento_aleatorio(self):
        for variante in ("B0", "B1"):
            self.assertTrue(silencioso(cenarios.aleatorio_evento, 30, 2, 2, 3, variante, 3))


class TestCircuitoTransicao(unittest.TestCase):
    """O circuito precisa concordar com a regra de referência em todos os casos."""

    def test_concorda_com_a_regra(self):
        rng = random.Random(1)
        prm = Parametros()
        snark = SnarkEmulado()
        for _ in range(500):
            beta = rng.randint(1, 80)
            itens = tuple(Item(rng.randint(0, beta), rng.randint(0, 1), int(rng.random() < 0.1))
                          for _ in range(rng.randint(0, prm.M)))
            pres = int(rng.random() < 0.8)
            reg = Registro(aleatorio(), "x", pres=pres, voto=pres * rng.randint(0, 1),
                           d=rng.randint(0, 1), beta=beta, itens=itens if pres else ())
            g, s, s2 = rng.randint(0, 1000), aleatorio(), aleatorio()
            w = C.testemunha_transicao(g, s, s2, reg, prm)
            self.assertEqual(w["g2"], atualizar(g, reg, prm))
            pub = {"C_ant": H(g, s), "C_novo": H(w["g2"], s2), "registro": reg.hash(prm.M),
                   "params": prm.hash()}
            snark.provar(C.TRANSICAO, pub, w)   # não pode levantar Violacao

    def test_decaimento_proporcional(self):
        """Mesma fração perdida, qualquer que seja o escore inicial."""
        prm = Parametros.calibrar(P_dia=12)
        dia = Registro(1, "dia", d=1)
        for g in (300, 375, 450, 900):
            perda = (g - atualizar(g, dia, prm)) / g
            self.assertAlmostEqual(perda, prm.lam / 1000, delta=1 / g)

    def test_calibracao_mantem_o_escore_medio(self):
        prm = Parametros.calibrar(P_dia=12)
        g = 375
        for _ in range(12):
            g = atualizar(g, Registro(1, "p", pres=1, voto=1, beta=40), prm)
        g = atualizar(g, Registro(1, "dia", d=1), prm)
        self.assertLess(abs(g - 375), 10)

    def test_teto(self):
        prm = Parametros()
        reg = Registro(1, "x", pres=1, voto=1, beta=1, itens=(Item(1, 1, 0),))
        self.assertEqual(atualizar(990, reg, prm), 1000)


class TestRotulo(unittest.TestCase):
    def test_limiar(self):
        snark, s = SnarkEmulado(), aleatorio()
        snark.provar(C.ROTULO, {"C": H(300, s), "tau": 300, "desafio": 1}, {"g": 300, "s": s})
        with self.assertRaises(Violacao):
            snark.provar(C.ROTULO, {"C": H(299, s), "tau": 300, "desafio": 1}, {"g": 299, "s": s})


class TestMerkle(unittest.TestCase):
    def test_caminhos(self):
        m = Merkle(4)
        folhas = [aleatorio() for _ in range(9)]
        for x in folhas:
            m.inserir(x)
        for i, x in enumerate(folhas):
            irmaos, bits = m.caminho(i)
            r = x
            for sib, b in zip(irmaos, bits):
                r = H(sib, r) if b else H(r, sib)
            self.assertEqual(r, m.raiz())


if __name__ == "__main__":
    unittest.main()
