# Segurança

## Modelo de ameaça (resumo)

Este servidor pode **mexer em dinheiro**: reembolsar vendas e sacar o saldo, além de alterar afiliados e webhooks. Por isso leitura é livre, mas **toda ação passa por prévia, código e confirmação**.

| Risco | Defesa |
|---|---|
| Acesso sem credencial | `MCP_SECRET` com no mínimo 24 caracteres; sem ele (e sem as credenciais da Kiwify) o servidor **recusa subir**. Comparação em tempo constante (`hmac.compare_digest`) |
| Descoberta do endpoint | Qualquer caminho sem o segredo responde 404; `/health` devolve só status |
| Ação executada sem querer | `preparar_*` nunca escreve; só `confirmar_acao` executa. O código é de **uso único**, expira (padrão 15 min) e pode ser cancelado. Coberto por testes |
| Reembolso ou saque irreversível por engano | Exigem `confirmo_irreversivel=true` além do código; o saque confere o saldo disponível antes |
| Saque duplicado | Cada saque preparado leva um `Idempotency-Key` próprio |
| Vazamento de dados de compradores | CPF/CNPJ, telefone, rua, número e CEP vêm mascarados; `mostrar_contato=true` é registrado na auditoria |
| Vazamento de credenciais | Só em variável de ambiente, fora da URL; mascaradas em saídas, erros e auditoria |
| Texto de terceiros virar instrução | Nomes, e-mails e descrições vindos da Kiwify são tratados como dados |
| Container com privilégio demais | A imagem roda como usuário sem privilégios (uid 10001) |

## O que **não** está coberto

- O segredo vai na URL (`/<MCP_SECRET>/mcp`) por compatibilidade com clientes MCP que não enviam cabeçalho. Logs de proxy reverso podem registrar a URL: trate-a como senha e **não** a monitore em ferramentas externas. O cabeçalho `Authorization: Bearer` também é aceito e é preferível quando o cliente suporta.
- A proteção contra DNS rebinding do SDK está desligada (o servidor roda atrás de proxy com domínio próprio); o segredo é a defesa.
- Não há TLS embutido: use proxy reverso com HTTPS.
- Não há limite de requisições de entrada: use o do proxy. A Kiwify limita a 100 chamadas por minuto.
- O segredo é único e compartilhado, sem rotação automática. Para trocar, mude `MCP_SECRET` e reinicie.

## A confirmação é uma convenção, não uma barreira técnica

O servidor não consegue saber se **uma pessoa** aprovou a prévia: quem chama `confirmar_acao` com o código correto executa a ação. A proteção depende de o cliente (o Claude) seguir a instrução de só confirmar após o OK explícito do usuário, e de o `MCP_SECRET` estar protegido. Um agente induzido por texto malicioso poderia tentar confirmar sozinho.

A defesa mais forte é **não dar o poder**: na chave da Kiwify, **não marque** as permissões de reembolso e financeiro. Sem elas, a Kiwify deve recusar a ação (erro de permissão) mesmo que alguém confirme; confira isso com uma chave de teste antes de confiar.

Se uma confirmação falhar no meio (por exemplo, erro de rede), o código já foi consumido. Antes de preparar de novo, confira `saques` ou `listar_vendas`: um novo saque preparado leva outra chave de idempotência.

## Reportar uma vulnerabilidade

Abra uma *security advisory* privada em **Security → Report a vulnerability** neste repositório. Não abra issue pública com detalhes de exploração.
