import asyncio
import json
import os
import tempfile
from urllib.parse import parse_qs

import httpx
import pytest

os.environ.update({"KIWIFY_CLIENT_ID": "cid", "KIWIFY_CLIENT_SECRET": "csec", "KIWIFY_ACCOUNT_ID": "acc1",
                   "MCP_SECRET": "s" * 32})
os.environ["AUDITORIA_ARQUIVO"] = os.path.join(tempfile.mkdtemp(), "aud.jsonl")

from app import server  # noqa: E402
from app.kiwify import Kiwify, janelas  # noqa: E402

VENDA = {"id": "v1", "status": "paid", "payment_method": "pix", "net_amount": 8730, "created_at": "2026-09-10",
         "product": {"id": "p1", "name": "Curso Exemplo"},
         "customer": {"name": "Maria", "email": "maria@exemplo.com", "cpf": "00011122233", "mobile": "+5511987654321",
                      "address": {"street": "Rua A", "number": "10", "city": "Campinas", "state": "SP", "zipcode": "11000000"}}}
VENDA2 = {**VENDA, "id": "v2", "status": "refunded", "net_amount": 5000}


class KiwiFake:
    def __init__(self):
        self.chamadas = []
        self.tokens = 0
        self.expirar_proximo = False

    def handler(self, req: httpx.Request) -> httpx.Response:
        p = req.url.path.removeprefix("/v1")
        if p == "/oauth/token":
            corpo = parse_qs(req.content.decode())
            assert corpo == {"client_id": ["cid"], "client_secret": ["csec"]}
            self.tokens += 1
            return httpx.Response(200, json={"access_token": f"tk{self.tokens}", "expires_in": 86400})
        assert req.headers["x-kiwify-account-id"] == "acc1"
        if self.expirar_proximo:
            self.expirar_proximo = False
            return httpx.Response(401, json={"message": "expired"})
        q = dict(req.url.params)
        self.chamadas.append((req.method, p, q, json.loads(req.content) if req.content else None, dict(req.headers)))
        if req.method == "GET":
            if p == "/sales":
                return httpx.Response(200, json={"pagination": {"count": 2, "page_number": 1, "page_size": 100},
                                                 "data": [VENDA, VENDA2]})
            if p == "/sales/v1":
                return httpx.Response(200, json=VENDA)
            if p == "/sales/v2":
                return httpx.Response(200, json=VENDA2)
            if p == "/stats":
                return httpx.Response(200, json={"total_sales": 2, "total_net_amount": 13730})
            if p == "/balance":
                return httpx.Response(200, json={"available": 20000, "pending": 5000})
            if p == "/webhooks":
                return httpx.Response(200, json={"data": [{"id": "w1", "url": "https://n8n/x", "token": "segredoWH"}]})
            return httpx.Response(404, json={"message": "not found"})
        return httpx.Response(200, json={"ok": True})


@pytest.fixture
def fake():
    f = KiwiFake()
    k = Kiwify("cid", "csec", "acc1")
    k._http = httpx.AsyncClient(base_url="https://public-api.kiwify.com/v1", transport=httpx.MockTransport(f.handler))
    server.kw = k
    server.pendencias._acoes.clear()
    return f


def run(c):
    return asyncio.run(c)


def codigo(p):
    return p.split("Código: ")[1].split()[0]


def escritas(f):
    return [c for c in f.chamadas if c[0] != "GET"]


def test_janelas_90_dias():
    j = janelas("2026-01-01", "2026-12-31")
    assert len(j) == 5 and j[0] == ("2026-01-01", "2026-03-31") and j[-1][1] == "2026-12-31"


def test_venda_mascara_dados_pessoais(fake):
    r = run(server.ver_venda("v1"))
    assert "00011122233" not in r and "987654321" not in r and "Rua A" not in r
    assert "Campinas" in r and "maria@exemplo.com" in r and "R$ 87,30" in r
    r = run(server.ver_venda("v1", mostrar_contato=True))
    assert "00011122233" in r


def test_listar_vendas_datas_e_limite(fake):
    run(server.listar_vendas("2026-09-01", "2026-09-30"))
    q = fake.chamadas[-1][2]
    assert q["start_date"] == "2026-09-01 00:00:00.000" and q["end_date"] == "2026-09-30 23:59:59.999"
    assert "90 dias" in run(server.listar_vendas("2026-01-01", "2026-06-30"))


def test_resumo_por_produto(fake):
    r = json.loads(run(server.resumo_vendas("2026-09-01", "2026-09-30")))
    c = r["calculado_das_vendas"]
    assert c["vendas_pagas"] == 1 and c["liquido_pago_brl"] == "R$ 87,30"
    assert c["por_status"] == {"paid": 1, "refunded": 1}
    assert r["totais_kiwify"]["total_net_amount_brl"] == "R$ 137,30"


def test_reembolso_irreversivel(fake):
    prev = run(server.preparar_reembolso("v1"))
    assert "IRREVERSÍVEL" in prev and "Curso Exemplo" in prev and not escritas(fake)
    assert "irreversível" in run(server.confirmar_acao(codigo(prev)))
    assert not escritas(fake)
    assert run(server.confirmar_acao(codigo(prev), confirmo_irreversivel=True)).startswith("Feito")
    assert escritas(fake)[0][:2] == ("POST", "/sales/v1/refund")


def test_reembolso_recusa_venda_ja_reembolsada(fake):
    assert "não há o que reembolsar" in run(server.preparar_reembolso("v2"))


def test_saque_valida_saldo_e_idempotencia(fake):
    assert "não dá para sacar" in run(server.preparar_saque(500))
    prev = run(server.preparar_saque(150.5))
    assert "R$ 150,50" in prev
    run(server.confirmar_acao(codigo(prev), confirmo_irreversivel=True))
    m, p, _, corpo, h = escritas(fake)[0]
    assert (m, p, corpo) == ("POST", "/payouts", {"amount": 15050}) and len(h["idempotency-key"]) == 36


def test_token_renova_quando_expira(fake):
    run(server.saldo())
    fake.expirar_proximo = True
    r = run(server.saldo())
    assert "R$ 200,00" in r and fake.tokens == 2


def test_webhook_token_mascarado_e_apagar_irreversivel(fake):
    r = run(server.webhooks())
    assert "segredoWH" not in r
    prev = run(server.preparar_webhook("criar", nome="n8n", url="http://inseguro", produtos="all", gatilhos=["x"]))
    assert "https://" in prev
    prev = run(server.preparar_webhook("criar", nome="n8n", url="https://n8n.x/w", produtos="all",
                                       gatilhos=["compra_aprovada"], token="tok123"))
    assert "tok123" not in prev
    run(server.confirmar_acao(codigo(prev)))
    assert escritas(fake)[0][3]["token"] == "tok123"


def test_ids_validados(fake):
    assert "inválido" in run(server.ver_venda("../balance"))


def test_auditoria_sem_dados_pessoais(fake):
    prev = run(server.preparar_reembolso("v1"))
    run(server.cancelar_acao(codigo(prev)))
    assert "00011122233" not in open(os.environ["AUDITORIA_ARQUIVO"]).read()


def test_codigo_de_confirmacao_e_de_uso_unico(fake):
    prev = run(server.preparar_saque(10))
    c = codigo(prev)
    assert run(server.confirmar_acao(c, confirmo_irreversivel=True)).startswith("Feito")
    assert "inválido, já usado ou expirado" in run(server.confirmar_acao(c, confirmo_irreversivel=True))
    assert len(escritas(fake)) == 1  # o saque saiu uma vez só


def test_codigo_expira(fake):
    prev = run(server.preparar_saque(10))
    c = codigo(prev)
    server.pendencias._acoes[c].criada_em -= server.pendencias.validade_s + 1
    assert "inválido, já usado ou expirado" in run(server.confirmar_acao(c, confirmo_irreversivel=True))
    assert not escritas(fake)


def test_preparar_nunca_escreve(fake):
    run(server.preparar_reembolso("v1"))
    run(server.preparar_saque(10))
    run(server.preparar_afiliado("a1", comissao=10))
    run(server.preparar_webhook("apagar", webhook_id="w1"))
    assert not escritas(fake)


def test_cancelar_descarta_a_acao(fake):
    c = codigo(run(server.preparar_saque(10)))
    run(server.cancelar_acao(c))
    assert "inválido, já usado ou expirado" in run(server.confirmar_acao(c, confirmo_irreversivel=True))
    assert not escritas(fake)
