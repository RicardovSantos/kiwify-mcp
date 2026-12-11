"""Mascaramento de segredos, ações pendentes (prévia + código) e trilha de auditoria."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

# ---------------------------------------------------------------- mascaramento

CHAVE_SENSIVEL = re.compile(
    r"(pass|pwd|secret|token|key|private|credential|auth|cookie|session|salt|dsn|"
    r"database_url|db_url|redis_url|mongo_url|connection|cert|signature|webhook)",
    re.IGNORECASE,
)
# Variáveis que costumam ser inofensivas e ajudam no diagnóstico.
CHAVE_SEGURA = re.compile(
    r"^(port|host|hostname|node_env|env|tz|lang|log_level|debug|app_name|"
    r"[a-z_]*_port|[a-z_]*_host|[a-z_]*_enabled|[a-z_]*_mode|[a-z_]*_timezone)$",
    re.IGNORECASE,
)

PADROES_TEXTO = [
    # credencial dentro de URL: scheme://usuario:senha@host
    (re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]+:)([^@\s]+)(@)"), r"\1••••\3"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1••••"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "••••(jwt)"),
    (re.compile(r"\b(sk|pk|rk|ghp|gho|ghs|xox[abp])[-_][A-Za-z0-9_-]{12,}\b"), "••••(chave)"),
    (re.compile(r"(?i)\b((?:[a-z0-9_]*)(?:pass(?:word)?|secret|token|api[_-]?key)[a-z0-9_]*\s*[=:]\s*)(\"?)[^\s\"',;]+"),
     r"\1\2••••"),
]


def mascarar_texto(texto: str) -> str:
    for padrao, troca in PADROES_TEXTO:
        texto = padrao.sub(troca, texto)
    return texto


def valor_mascarado(v: str) -> str:
    if not v:
        return ""
    return f"•••• ({len(v)} caracteres)"


def mascarar_env_texto(env: str) -> str:
    """Mascara um bloco KEY=VALUE, mantendo visíveis só as chaves claramente inofensivas."""
    linhas = []
    for linha in env.splitlines():
        chave, sep, valor = linha.partition("=")
        if sep and chave.strip() and not chave.lstrip().startswith("#"):
            k = chave.strip()
            if not CHAVE_SEGURA.match(k):
                valor = valor_mascarado(valor)
            linhas.append(f"{chave}={valor}")
        else:
            linhas.append(linha)
    return "\n".join(linhas)


CAMPOS_NEUTROS = {"key", "uuid", "id", "name", "keys", "is_shown_once", "is_preview"}


def mascarar(obj: Any, _chave: str = "") -> Any:
    """Percorre JSON e esconde segredos: chaves sensíveis, campos env e padrões em texto."""
    if isinstance(obj, dict):
        # Variável no formato {"key": "NOME", "value": "..."} (como o Coolify devolve).
        if isinstance(obj.get("key"), str) and not CHAVE_SEGURA.match(obj["key"]):
            obj = {k: (valor_mascarado(v) if k in ("value", "real_value") and isinstance(v, str) and v else v)
                   for k, v in obj.items()}
        saida = {}
        for k, v in obj.items():
            if k in CAMPOS_NEUTROS:
                saida[k] = mascarar(v, k)
            elif isinstance(v, str) and k.lower() in ("env", "environment", "dotenv"):
                saida[k] = mascarar_env_texto(v)
            elif isinstance(v, (str, int, float)) and v != "" and CHAVE_SENSIVEL.search(str(k)) \
                    and not isinstance(v, bool) and not str(v).startswith("••••"):
                saida[k] = valor_mascarado(str(v))
            else:
                saida[k] = mascarar(v, k)
        return saida
    if isinstance(obj, list):
        return [mascarar(v, _chave) for v in obj]
    if isinstance(obj, str):
        return mascarar_texto(obj)
    return obj


# ------------------------------------------------------------------- env

def ler_env(texto: str) -> list[tuple[str, str | None, str]]:
    """Lista de (chave, valor, linha original). Comentários e linhas soltas vêm com chave ''."""
    itens = []
    for linha in (texto or "").splitlines():
        chave, sep, valor = linha.partition("=")
        if sep and chave.strip() and not chave.lstrip().startswith("#"):
            itens.append((chave.strip(), valor, linha))
        else:
            itens.append(("", None, linha))
    return itens


def montar_env(itens: list[tuple[str, str | None, str]]) -> str:
    return "\n".join(f"{k}={v}" if k else linha for k, v, linha in itens)


def impressao(valor: Any) -> str:
    return hashlib.sha256(json.dumps(valor, sort_keys=True, default=str).encode()).hexdigest()[:16]


# ------------------------------------------------------- ações pendentes

@dataclass
class Acao:
    codigo: str
    titulo: str
    detalhes: dict[str, Any]
    executar: Callable[[], Awaitable[Any]]
    irreversivel: bool = False
    criada_em: float = field(default_factory=time.time)


class Pendencias:
    def __init__(self, validade_s: int = 900):
        self.validade_s = validade_s
        self._acoes: dict[str, Acao] = {}
        self._lock = threading.Lock()

    def _limpar(self) -> None:
        agora = time.time()
        for c in [c for c, a in self._acoes.items() if agora - a.criada_em > self.validade_s]:
            del self._acoes[c]

    def criar(self, titulo: str, detalhes: dict, executar: Callable[[], Awaitable[Any]],
              irreversivel: bool = False) -> Acao:
        with self._lock:
            self._limpar()
            codigo = "EP-" + "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(5))
            acao = Acao(codigo, titulo, detalhes, executar, irreversivel)
            self._acoes[codigo] = acao
            return acao

    def retirar(self, codigo: str) -> Acao | None:
        """Retira a ação (uso único). Expirada ou inexistente devolve None."""
        with self._lock:
            self._limpar()
            return self._acoes.pop((codigo or "").strip().upper(), None)

    def devolver(self, acao: Acao) -> None:
        with self._lock:
            self._acoes[acao.codigo] = acao

    def cancelar(self, codigo: str) -> bool:
        return self.retirar(codigo) is not None

    def listar(self) -> list[Acao]:
        with self._lock:
            self._limpar()
            return list(self._acoes.values())


# ------------------------------------------------------------- auditoria

class Auditoria:
    def __init__(self, caminho: str):
        self.caminho = caminho
        os.makedirs(os.path.dirname(caminho) or ".", exist_ok=True)
        self._lock = threading.Lock()

    def registrar(self, evento: str, **dados: Any) -> None:
        linha = {"quando": datetime.now(timezone.utc).isoformat(timespec="seconds"), "evento": evento,
                 **mascarar(dados)}
        with self._lock, open(self.caminho, "a", encoding="utf-8") as f:
            f.write(json.dumps(linha, ensure_ascii=False, default=str) + "\n")

    def ultimos(self, n: int) -> list[dict]:
        try:
            with open(self.caminho, encoding="utf-8") as f:
                linhas = f.readlines()[-n:]
        except FileNotFoundError:
            return []
        saida = []
        for l in linhas:
            try:
                saida.append(json.loads(l))
            except ValueError:
                pass
        return saida
