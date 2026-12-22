# Vendamigo pagamentos — backend Render (Node puro)

Alternativa ao `cloudflare-worker/` (que recusou o certificado da Efí no mTLS),
reaproveitando a mesma lógica de negócio. Node puro, **sem dependências**,
**desligado por padrão** (`PAYMENTS_ENABLED=false`): sem essa variável em
`true`, só `/health` responde e o resto devolve 503. Nenhum segredo no código.

## Rotas

- `GET /health` — `{ ok, env, paymentsEnabled, config }`, sempre responde.
  `config` é diagnóstico seguro das chaves cadastradas (sem valor,
  trecho, id ou e-mail): presença das variáveis, URL pública
  válida, conta de serviço do Firebase parseável/do projeto certo e troca
  de token OAuth do Google aceita (cache, sem ler dados), e
  `cert.pem`/`key.pem` parseáveis, combinando entre si e certificado
  dentro da validade, e `efiToken`: tenta obter o token OAuth da Efí no
  ambiente configurado (mTLS, timeout curto, cache), só sim/não, mais
  `efiTokenStatus` (código HTTP, ou 0 sem resposta) e
  `efiTokenErrorKind` (categoria genérica como `unauthorized`, `forbidden`,
  `bad_request`, `network`, `tls`, `timeout` ou `unknown`), sem corpo nem
  mensagem da Efí, e `webhookRegistered`/`webhookErrorKind` (só sim/não e
  categoria genérica, sem URL, HMAC, chave Pix ou token) — o diagnóstico
  não cria cobrança nem movimenta dinheiro.
- `POST /charges` `{ orderId }` — valida pedido/valor no Firestore, cria a
  cobrança imediata na Efí (txid determinístico por pedido), grava QR e
  copia-e-cola em `orders` + `orderTracking`.
- `GET /status?orderId=...` — `paymentStatus`, copia-e-cola (se aguardando)
  e expiração. Aguardando pagamento, **reconsulta a cobrança na Efí** antes
  de responder (não depende só do webhook, pois o Render gratuito dorme):
  só marca pago com `CONCLUIDA` + chave + valor exatos, liberando digital e
  fila de 48h pelas regras existentes; cobrança removida/expirada vira
  `expirado`; falha temporária da Efí devolve o estado atual.
- `POST /webhook?hmac=...&ignorar=` — a Efí acrescenta `/pix` ao fim da URL
  cadastrada; com `&ignorar=` o sufixo vira valor do parâmetro e a rota segue
  `/webhook`. O `hmac` é `HMAC-SHA256(WEBHOOK_SECRET, "vendamigo-webhook")`
  em hex, conferido em tempo constante. Antes de marcar pago, **reconsulta a
  cobrança na Efí** e só aceita `CONCLUIDA` com chave e valor exatos; libera
  digital e fila de 48h como no Worker.
- Webhook automático: ao subir com `PAYMENTS_ENABLED=true`, o próprio
  servidor cadastra o webhook na Efí (PUT idempotente para a chave Pix
  configurada, mesma URL HMAC, `x-skip-mtls-checking: true`, base
  `PUBLIC_BASE_URL`), uma vez por configuração, sem derrubar o servidor se
  falhar (nova tentativa após 60s, ex.: próximo `/health`). Com pagamentos
  desligados, não cadastra nada. Assim o `ADMIN_TOKEN` nunca precisa sair
  do Render.
- `POST /admin/webhook` — caminho manual opcional: exige
  `Authorization: Bearer <ADMIN_TOKEN>` e cadastra na Efí a URL acima.
  Base pública: `PUBLIC_BASE_URL` ou o host da requisição.

## mTLS Efí

`https.Agent` com certificado cliente lido dos Secret Files do Render
`/etc/secrets/cert.pem` e `/etc/secrets/key.pem` (caminhos trocáveis por
`EFI_CERT_PATH`/`EFI_KEY_PATH`). De cada arquivo é extraído **só o primeiro
bloco PEM** — o `cert.pem` pode vir com a cadeia junto, mas para a Efí vale o
certificado folha. O agente é criado sob demanda, só quando uma chamada à
Efí acontece. Com pagamentos desligados, o `/health` só lê os arquivos
para o diagnóstico (parse/validade/combinação) e para o teste
de token OAuth (`efiToken`), sem criar cobrança.

## Configuração (painel do Render, nada no código)

Variáveis: `PAYMENTS_ENABLED=false`, `EFI_ENV=homologacao`,
`FIREBASE_PROJECT_ID=agua-e-gas-pedidos` e, como segredos (`sync: false` no
`render.yaml`): `EFI_CLIENT_ID`, `EFI_CLIENT_SECRET`, `EFI_PIX_KEY`,
`WEBHOOK_SECRET`, `ADMIN_TOKEN`, `FIREBASE_SERVICE_ACCOUNT_JSON`,
`PUBLIC_BASE_URL`. Secret Files: `cert.pem` e `key.pem`.

Firestore é acessado por service account (JWT RS256 assinado com
`node:crypto`, REST), igual ao Worker.

## Rodar e testar local

```sh
npm test          # node --test, sem rede e sem segredos reais
npm start         # sobe desligado na porta $PORT (padrão 10000)
curl localhost:10000/health
```

## Estado

Repositório público só com código, sem segredos. Os segredos e os Secret
Files (`cert.pem`/`key.pem`) são cadastrados apenas no painel do Render.
Testar em homologação antes de ligar `PAYMENTS_ENABLED=true`.

## Diagnóstico da última cobrança

O `/health` inclui `lastChargeStatus`, `lastChargeErrorKind`, `lastChargeStage` e `lastChargeAt`: só código HTTP, categoria genérica, etapa e hora da última tentativa de gerar Pix. Não expõe pedido, chave Pix, token, QR, copia-e-cola nem corpo/mensagem da Efí. Tentativa repetida do mesmo pedido reaproveita a cobrança existente na Efí (409 `txid_duplicado` não trava o cliente) e usa o `pixCopiaECola` da cobrança se o endpoint da imagem do QR falhar.

## Repasse automático ao lojista (desligado por padrão)

Pedido do dono em 2026-12-22: assim que o Pix da compra cair, em cerca de
1 minuto a parte líquida da loja vai automaticamente para o Pix de
recebimento cadastrado dela; só a comissão fica na plataforma.

Estado: código pronto e **desligado** (`AUTO_STORE_PAYOUT_ENABLED=false`,
`AUTO_STORE_PAYOUT_DELAY_SECONDS=60`). Ao confirmar o pagamento
(`markPaid`, reconsultando a Efí), o servidor agenda o envio
`PUT /v3/gn/pix/:idEnvio` com `idEnvio` determinístico por pedido, trava de
status gravada antes de enviar, um envio por vez e status no pedido
(`agendado` → `processando` → `enviado` → `realizado` pelo webhook
reconsultado na Efí). Pedido já dividido por split (loja com conta Efí) não
repassa de novo. Recusa clara (limite, escopo, chave inválida) cai para
`pendente-manual` (saque diário/fila), sem reenviar sozinho; erro
5xx/timeout fica `processando` para webhook/consulta pelo mesmo `idEnvio`.
Comissão da rede não vai neste envio. Se o servidor dormir/reiniciar e o
timer se perder, consultar o pedido pago com repasse vencido dispara o envio.

**Limite da conta atual (documentação oficial Efí, conferida em
2026-12-22):** envio Pix via API exige escopo `pix.send` (+
`gn.pix.send.read` para consultar) e webhook na chave pagadora (já
cadastrado). Limite diário pré-aprovado: **Efí Pro R$ 0,30** e Efí Empresas
R$ 1,00, só para si mesmo ou contatos seguros; **alterar o limite de envio
exige conta Efí Empresas**. Ou seja: na conta pessoa física atual o repasse
automático de valor normal de venda será recusado por limite e cairá para
manual. Para ligar de verdade: conta Efí Empresas (CNPJ) ou confirmação
escrita da Efí de limite maior, escopos `pix.send`/`gn.pix.send.read` na
aplicação Vendamigo em produção, e teste pequeno aprovado pelo dono antes
de `AUTO_STORE_PAYOUT_ENABLED=true`. Tarifa publicada de envio Pix via API
a confirmar no contrato da conta (comunidade Efí citou 1,19% com mínimo de
R$ 0,50; a tabela oficial lista Pix grátis nas transferências e 1,19% no
recebimento via API) — confirmar antes de ligar, pois tarifa de envio
reduz o que sobra para a plataforma.
