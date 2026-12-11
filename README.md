<p align="center"><img src="docs/images/banner.svg" alt="kiwify-mcp" width="100%"></p>

<p align="center">
  <a href="https://github.com/RicardovSantos/kiwify-mcp/actions/workflows/ci.yml"><img src="https://github.com/RicardovSantos/kiwify-mcp/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.12-3776ab" alt="Python 3.12">
  <img src="https://img.shields.io/badge/licen%C3%A7a-MIT-green" alt="MIT">
</p>

Servidor [MCP](https://modelcontextprotocol.io) para o Claude (ou qualquer cliente MCP) acompanhar e operar uma conta [Kiwify](https://kiwify.com) (infoprodutos): vendas, saldo, afiliados, webhooks e mais.

**Leitura livre. Toda ação passa por prévia + código + confirmação.**

<p align="center"><img src="docs/images/fluxo-confirmacao.svg" alt="Nenhuma ação sai sem prévia, código e confirmação" width="90%"></p>

> **Atenção:** este servidor pode reembolsar vendas e sacar saldo. Leia o [SECURITY.md](SECURITY.md), principalmente a seção sobre a confirmação ser uma convenção, e crie a chave da Kiwify só com as permissões que você realmente quer liberar.

## Por que eu fiz este MCP

| Problema | Solução |
|---|---|
| Acompanhar vendas, saldo e saques de um infoproduto exigia o painel, e os compradores têm dados pessoais. | Resumo e vendas com UTM, dados de comprador mascarados (LGPD), e reembolso e saque tratados como irreversíveis: prévia, confirmação e chave que impede repetição. |

## Ferramentas

Leitura:

| Ferramenta | Para quê |
|---|---|
| `conta` | Dados da conta e entidades legais |
| `resumo_vendas` | Totais (vendas, líquido, aprovação de cartão, reembolso, chargeback, boleto) com quebra por produto, forma de pagamento e status. Períodos longos são divididos em janelas de 90 dias |
| `listar_vendas` | Vendas com filtros (status, produto, forma, afiliado), até 90 dias por consulta |
| `ver_venda` | Detalhe da venda (pagamento, UTM, afiliado); `mostrar_contato=true` revela CPF, telefone e endereço (fica registrado) |
| `produtos` | Produtos; com id, ofertas, links, bumps e assinaturas |
| `saldo` / `saques` | Saldo disponível e a liberar; histórico de saques |
| `afiliados` | Afiliados, comissão e status |
| `webhooks` | Webhooks (token mascarado) |
| `parcelados` | Planos do Parcelado Kiwify |
| `participantes_evento` | Ingressos e check-in de produtos do tipo evento |
| `historico_acoes` | Trilha de auditoria |

Ações (só preparam; executam em `confirmar_acao`):

| Ferramenta | Para quê |
|---|---|
| `preparar_reembolso` | Reembolsar uma venda (irreversível) |
| `preparar_saque` | Sacar o saldo para a conta cadastrada (irreversível, com `Idempotency-Key`) |
| `preparar_afiliado` | Mudar comissão ou status de um afiliado |
| `preparar_webhook` | Criar, atualizar ou apagar um webhook |
| `confirmar_acao` / `cancelar_acao` / `acoes_pendentes` | Fila de confirmação |

Proteções: a API devolve dinheiro em centavos e toda resposta ganha um campo `*_brl` em reais; dados pessoais de compradores e afiliados vêm mascarados (cidade e estado ficam visíveis); reembolso e saque exigem `confirmo_irreversivel=true` e o saque confere o saldo antes; o token OAuth da Kiwify é renovado sozinho; credenciais nunca aparecem em resposta, log ou auditoria.

## Credenciais na Kiwify

Kiwify → **Apps → API → Criar API Key**. Marque só as permissões que quiser liberar (vendas, reembolso, financeiro, produtos, afiliados, webhooks, estatísticas, eventos, parcelado) e copie `client_id`, `client_secret` e `account_id`.

> Para deixar o MCP **sem poder** reembolsar ou sacar, não marque essas permissões na chave. É a defesa mais forte, porque não depende de ninguém confirmar nada.

## Começando

```bash
git clone https://github.com/RicardovSantos/kiwify-mcp
cd kiwify-mcp
cp .env.example .env        # preencha (tabela abaixo)
docker compose up --build   # ou: pip install -r requirements.txt && python -m app.server
```

Endpoint: `http://127.0.0.1:8000/<MCP_SECRET>/mcp`. Para expor na internet, coloque um proxy reverso com HTTPS na frente. No Claude: *Configurações → Conectores → Adicionar conector personalizado*. Clientes que enviam cabeçalho também podem usar `Authorization: Bearer <MCP_SECRET>`. **A URL com o segredo é a senha do MCP**: se vazar, troque `MCP_SECRET` e reinicie.

### Variáveis de ambiente

| Variável | Obrigatória | Onde obter / para quê |
|---|---|---|
| `KIWIFY_CLIENT_ID`, `KIWIFY_CLIENT_SECRET`, `KIWIFY_ACCOUNT_ID` | **sim** | Kiwify → *Apps → API → Criar API Key*. Guarde no painel de segredos do host, **nunca** no repositório |
| `MCP_SECRET` | **sim** | Segredo do endpoint, mínimo 24 caracteres. Gere com `python -c "import secrets;print(secrets.token_urlsafe(32))"`. Sem ele o servidor não sobe |
| `AUDITORIA_ARQUIVO` | não | Padrão `/data/auditoria.jsonl` (monte `/data` como volume) |
| `VALIDADE_CONFIRMACAO_S` | não | Quanto tempo um código de confirmação vale (padrão 900 s) |
| `PORT` / `LOG_LEVEL` | não | Padrão `8000` / `INFO` |

## Testes

```bash
pip install -r requirements.txt pytest
python -m pytest -q
```

Os testes (15) usam transporte HTTP simulado: não precisam de rede nem de credencial. Cobrem mascaramento de dados pessoais, prévia sem escrita, código de uso único, expiração, cancelamento, trava de ação irreversível e checagem de saldo. O CI roda testes e varredura de segredos (gitleaks).

## Segurança e limitações

Veja [SECURITY.md](SECURITY.md).

## Licença

[MIT](LICENSE) · Ricardo Santos
