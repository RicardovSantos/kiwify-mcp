"""Cliente da API pública da Kiwify (https://public-api.kiwify.com/v1).

Autenticação: client_id + client_secret geram um token OAuth (vale 24 h), que vai
como Bearer junto com o cabeçalho x-kiwify-account-id em toda chamada.
Limite da Kiwify: 100 chamadas por minuto.
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import date, datetime, timedelta
from typing import Any

import httpx

log = logging.getLogger("mcp-kiwify")

BASE = "https://public-api.kiwify.com/v1"
JANELA_MAX_DIAS = 90  # limite da Kiwify entre start_date e end_date em /sales


class ErroKiwify(Exception):
    """Mensagem já segura para mostrar (sem token, sem corpo cru)."""


def data_kiwify(d: str, fim: bool = False) -> str:
    """'2026-10-04' -> '2026-10-04 00:00:00.000' (ou 23:59:59.999 no fim do período)."""
    d = (d or "").strip()
    try:
        if len(d) == 10:
            dia = date.fromisoformat(d)
            return f"{dia.isoformat()} {'23:59:59.999' if fim else '00:00:00.000'}"
        return datetime.fromisoformat(d.replace("Z", "")).strftime("%Y-%m-%d %H:%M:%S.000")
    except ValueError:
        raise ErroKiwify(f"Data inválida: '{d}'. Use AAAA-MM-DD.") from None


def janelas(inicio: str, fim: str) -> list[tuple[str, str]]:
    """Divide um período em pedaços de até 90 dias (limite da Kiwify)."""
    a, b = date.fromisoformat(inicio[:10]), date.fromisoformat(fim[:10])
    if b < a:
        raise ErroKiwify("A data final é anterior à inicial.")
    saida = []
    while a <= b:
        c = min(a + timedelta(days=JANELA_MAX_DIAS - 1), b)
        saida.append((a.isoformat(), c.isoformat()))
        a = c + timedelta(days=1)
    return saida


class Kiwify:
    def __init__(self, client_id: str, client_secret: str, account_id: str, base: str = BASE):
        self._cid, self._secret, self.account_id = client_id, client_secret, account_id
        self._http = httpx.AsyncClient(base_url=base, timeout=30.0, headers={"Accept": "application/json"})
        self._token: str | None = None
        self._expira = 0.0
        self._lock = asyncio.Lock()

    async def fechar(self) -> None:
        await self._http.aclose()

    async def _obter_token(self, forcar: bool = False) -> str:
        async with self._lock:
            if self._token and not forcar and time.time() < self._expira - 120:
                return self._token
            r = await self._http.post("/oauth/token", data={"client_id": self._cid, "client_secret": self._secret})
            if r.status_code >= 400:
                log.info("falha no oauth: %s", r.status_code)
                raise ErroKiwify(
                    "A Kiwify recusou as credenciais (client_id/client_secret). Confira em Apps > API na Kiwify; "
                    "se a chave foi recriada, atualize as variáveis."
                )
            dados = r.json()
            self._token = dados["access_token"]
            self._expira = time.time() + int(dados.get("expires_in", 86400))
            return self._token

    async def chamar(self, metodo: str, caminho: str, params: dict | None = None, corpo: Any = None,
                     cabecalhos: dict | None = None) -> Any:
        params = {k: ("true" if v is True else "false" if v is False else str(v))
                  for k, v in (params or {}).items() if v not in (None, "")}
        for tentativa in range(2):
            token = await self._obter_token(forcar=tentativa == 1)
            h = {"Authorization": f"Bearer {token}", "x-kiwify-account-id": self.account_id, **(cabecalhos or {})}
            r = await self._http.request(metodo, caminho, params=params, json=corpo, headers=h)
            if r.status_code == 401 and tentativa == 0:
                continue  # token pode ter expirado antes da hora; pega outro uma vez
            break
        if r.status_code == 429:
            raise ErroKiwify("Limite da Kiwify atingido (100 chamadas/min). Espere um minuto.")
        try:
            dados = r.json() if r.content else None
        except ValueError:
            dados = r.text
        if r.status_code >= 400:
            msg = dados.get("message") or dados.get("error") if isinstance(dados, dict) else ""
            dica = ""
            if r.status_code == 403 or (r.status_code == 401 and "access denied" in str(msg or "").lower()):
                dica = (" A chave de API não tem permissão para esta parte da Kiwify. Em Apps > API, edite ou recrie"
                        " a chave marcando a permissão correspondente e atualize as variáveis.")
            log.info("erro %s em %s %s", r.status_code, metodo, caminho)
            raise ErroKiwify(f"A Kiwify respondeu {r.status_code} em {metodo} {caminho}.{dica} {str(msg or '')[:400]}".strip())
        return dados

    async def get(self, caminho: str, params: dict | None = None) -> Any:
        return await self.chamar("GET", caminho, params)

    async def todas_vendas(self, inicio: str, fim: str, filtros: dict | None = None, limite: int = 3000) -> list[dict]:
        """Busca vendas em janelas de 90 dias, paginando, até `limite`."""
        vendas: list[dict] = []
        for a, b in janelas(inicio, fim):
            pagina = 1
            while len(vendas) < limite:
                dados = await self.get("/sales", {**(filtros or {}), "start_date": data_kiwify(a),
                                                  "end_date": data_kiwify(b, fim=True),
                                                  "page_size": 100, "page_number": pagina})
                itens = (dados or {}).get("data", []) if isinstance(dados, dict) else []
                vendas.extend(i for i in itens if isinstance(i, dict))
                pag = (dados or {}).get("pagination", {}) if isinstance(dados, dict) else {}
                total = int(pag.get("count") or 0)
                if not itens or pagina * 100 >= total:
                    break
                pagina += 1
        return vendas[:limite]
