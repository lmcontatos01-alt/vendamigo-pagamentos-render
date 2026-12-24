import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  createServer, centsToAmount, amountToCents, txidForOrder,
  timingSafeEqual, toFsValue, fromFsValue, firstPemBlock, webhookHmac,
  configDiagnostics, efiAccountConfig, ensureWebhookRegistered, webhookDiagnostics, getStatus, createCharge, lastChargeDiagnostics, classifyChargeError, splitCalculation, efiFavorecido,
  markPaid, scheduleStorePayout, executeStorePayout, handleStorePayoutWebhook, payoutIdEnvioForOrder, lastPayoutDiagnostics,
  cardEnabled, cardConfig, cardNotificationHmac, validCpf, validateCardCustomer, createCardCharge, getCardStatus, handleCardNotification,
} from '../src/server.js';

async function withServer(env, deps, fn) {
  const server = createServer(env, deps);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${server.address().port}`;
  try { await fn(base); } finally { await new Promise(resolve => server.close(resolve)); }
}

test('valor em centavos <-> Efí', () => {
  assert.equal(centsToAmount(11900), '119.00');
  assert.equal(centsToAmount(1), '0.01');
  assert.equal(amountToCents('119.00'), 11900);
  assert.equal(amountToCents('119'), null);
  assert.throws(() => centsToAmount(0));
});
test('txid determinístico e válido (26-35 alfanuméricos)', () => {
  const a = txidForOrder('pedido123');
  assert.equal(a, txidForOrder('pedido123'));
  assert.match(a, /^[A-Za-z0-9]{26,35}$/);
  assert.notEqual(a, txidForOrder('pedido124'));
});
test('comparação de segredo', () => {
  assert.equal(timingSafeEqual('abc', 'abc'), true);
  assert.equal(timingSafeEqual('abc', 'abd'), false);
  assert.equal(timingSafeEqual('', ''), false);
});
test('conversão Firestore', () => {
  const v = { a: 1, b: 'x', c: [true, null], d: { e: 2.5 } };
  assert.deepEqual(fromFsValue(toFsValue(v)), v);
});
test('firstPemBlock extrai só o primeiro bloco (cert com cadeia)', () => {
  const leaf = '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n';
  const chain = leaf + '-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n';
  assert.equal(firstPemBlock(chain), leaf);
  const key = '-----BEGIN TEST KEY-----\nCCCC\n-----END TEST KEY-----\n';
  assert.equal(firstPemBlock(key), key);
  assert.throws(() => firstPemBlock('sem pem'));
});
test('webhookHmac é estável e depende do segredo', () => {
  assert.equal(webhookHmac('segredo-teste'), webhookHmac('segredo-teste'));
  assert.match(webhookHmac('segredo-teste'), /^[0-9a-f]{64}$/);
  assert.notEqual(webhookHmac('segredo-teste'), webhookHmac('outro'));
});
test('desligado por padrão: health ok, resto 503', async () => {
  const env = { EFI_CERT_PATH: '/nao-existe/cert.pem', EFI_KEY_PATH: '/nao-existe/key.pem' };
  await withServer(env, {}, async base => {
    const h = await fetch(base + '/health');
    assert.equal(h.status, 200);
    assert.deepEqual(await h.json(), {
      ok: true, env: 'homologacao', paymentsEnabled: false,
      config: {
        efiActiveAccount: 'pf', efiActiveAccountValid: true,
        efiClientId: false, efiClientSecret: false, efiPixKey: false,
        efiPjClientId: false, efiPjClientSecret: false, efiPjPixKey: false,
        efiPjCert: false, efiPjKey: false, efiPjCertKeyMatch: false, efiPjCertValidNow: false, efiPjConfigured: false,
        webhookSecret: false, adminToken: false, publicBaseUrl: false,
        firebaseServiceAccount: false, firebaseToken: false,
        efiCert: false, efiKey: false, efiCertKeyMatch: false, efiCertValidNow: false, efiToken: false,
        efiTokenStatus: 0, efiTokenErrorKind: 'not_checked',
        webhookRegistered: false, webhookErrorKind: 'payments_disabled',
        lastChargeStatus: 0, lastChargeErrorKind: 'not_checked', lastChargeStage: '', lastChargeAt: null,
        autoStorePayoutEnabled: false, lastPayoutStatus: 0, lastPayoutErrorKind: 'not_checked', lastPayoutAt: null,
        cardPaymentsEnabled: false, efiAccountId: false, lastCardStatus: 0, lastCardErrorKind: 'not_checked', lastCardAt: null,
      },
    });
    const c = await fetch(base + '/charges', { method: 'POST', body: '{"orderId":"x"}' });
    assert.equal(c.status, 503);
    const s = await fetch(base + '/status?orderId=x');
    assert.equal(s.status, 503);
    const w = await fetch(base + '/webhook?hmac=x&ignorar=/pix', { method: 'POST', body: '{}' });
    assert.equal(w.status, 503);
  });
});
test('ligado: charges/status/webhook/admin com deps falsas', async () => {
  const env = { PAYMENTS_ENABLED: 'true', WEBHOOK_SECRET: 'segredo-teste', ADMIN_TOKEN: 'adm-teste', EFI_ENV: 'homologacao' };
  const seen = { charges: [], status: [], paid: [], registered: [] };
  const deps = {
    createCharge: async orderId => { seen.charges.push(orderId); return { status: 200, body: { paymentStatus: 'aguardando-pagamento', copyPaste: 'copia' } }; },
    getStatus: async orderId => { seen.status.push(orderId); return { status: 200, body: { paymentStatus: 'pago', copyPaste: '', paymentExpiresAt: null } }; },
    markPaid: async txid => { seen.paid.push(txid); return { ok: true }; },
    registerWebhook: async baseUrl => { seen.registered.push(baseUrl); return { ok: true }; },
  };
  await withServer(env, deps, async base => {
    const bad = await fetch(base + '/charges', { method: 'POST', body: '{}' });
    assert.equal(bad.status, 400);
    const c = await fetch(base + '/charges', { method: 'POST', body: '{"orderId":"pedido1"}' });
    assert.equal(c.status, 200);
    assert.equal((await c.json()).copyPaste, 'copia');

    const noId = await fetch(base + '/status');
    assert.equal(noId.status, 400);
    const s = await fetch(base + '/status?orderId=pedido1');
    assert.equal(s.status, 200);
    assert.equal((await s.json()).paymentStatus, 'pago');

    const wrong = await fetch(base + '/webhook?hmac=errado&ignorar=/pix', { method: 'POST', body: '{"pix":[{"txid":"t1"}]}' });
    assert.equal(wrong.status, 404);
    const good = await fetch(base + '/webhook?hmac=' + webhookHmac(env.WEBHOOK_SECRET) + '&ignorar=/pix',
      { method: 'POST', body: '{"pix":[{"txid":"t1"},{"txid":"t2"}]}' });
    assert.equal(good.status, 200);
    assert.deepEqual(seen.paid, ['t1', 't2']);

    const unauth = await fetch(base + '/admin/webhook', { method: 'POST' });
    assert.equal(unauth.status, 401);
    const auth = await fetch(base + '/admin/webhook', { method: 'POST', headers: { authorization: 'Bearer adm-teste' } });
    assert.equal(auth.status, 200);
    assert.equal(seen.registered.length, 1);

    const nf = await fetch(base + '/nada');
    assert.equal(nf.status, 404);
  });
  assert.deepEqual(seen.charges, ['pedido1']);
  assert.deepEqual(seen.status, ['pedido1']);
});
test('diagnóstico das chaves: só booleanos, sem expor valor', async () => {
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vendamigo-diag-'));
  const keyPath = path.join(dir, 'key.pem');
  const certPath = path.join(dir, 'cert.pem');
  fs.writeFileSync(keyPath, pem);
  fs.writeFileSync(certPath, '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n');
  const sa = {
    type: 'service_account', project_id: 'agua-e-gas-pedidos',
    private_key_id: 'id-falso', private_key: pem,
    client_email: 'teste@agua-e-gas-pedidos.iam.gserviceaccount.com',
  };
  const env = {
    EFI_CLIENT_ID: 'id-falso', EFI_CLIENT_SECRET: 'segredo-falso',
    EFI_PIX_KEY: 'chave-falsa', WEBHOOK_SECRET: 'w-falso', ADMIN_TOKEN: 'a-falso',
    PUBLIC_BASE_URL: 'https://exemplo.onrender.com',
    FIREBASE_SERVICE_ACCOUNT_JSON: JSON.stringify(sa),
    EFI_CERT_PATH: certPath, EFI_KEY_PATH: keyPath,
  };
  try {
    const ok = await configDiagnostics(env, { googleTokenCheck: async () => 'token-falso' });
    assert.deepEqual(ok, {
      efiActiveAccount: 'pf', efiActiveAccountValid: true,
      efiClientId: true, efiClientSecret: true, efiPixKey: true,
      efiPjClientId: false, efiPjClientSecret: false, efiPjPixKey: false,
      efiPjCert: false, efiPjKey: false, efiPjCertKeyMatch: false, efiPjCertValidNow: false, efiPjConfigured: false,
      webhookSecret: true, adminToken: true, publicBaseUrl: true,
      firebaseServiceAccount: true, firebaseToken: true,
      efiCert: false, efiKey: true, efiCertKeyMatch: false, efiCertValidNow: false, efiToken: false,
      efiTokenStatus: 0, efiTokenErrorKind: 'not_checked',
      webhookRegistered: false, webhookErrorKind: 'payments_disabled',
      lastChargeStatus: 0, lastChargeErrorKind: 'not_checked', lastChargeStage: '', lastChargeAt: null,
        autoStorePayoutEnabled: false, lastPayoutStatus: 0, lastPayoutErrorKind: 'not_checked', lastPayoutAt: null,
        cardPaymentsEnabled: false, efiAccountId: false, lastCardStatus: 0, lastCardErrorKind: 'not_checked', lastCardAt: null,
    });
    assert.equal(JSON.stringify(ok).includes('falso'), false);
    // efiToken: só sim/não, sem token nem segredo no resultado.
    const efiOk = await configDiagnostics(env, { googleTokenCheck: async () => 'token-falso', efiTokenCheck: async () => 'token-efi-falso' });
    assert.equal(efiOk.efiToken, true);
    assert.equal(JSON.stringify(efiOk).includes('falso'), false);
    assert.equal(efiOk.efiTokenStatus, 200);
    assert.equal(efiOk.efiTokenErrorKind, 'none');
    const authError = new Error('corpo-secreto-falso');
    authError.status = 401;
    const efiFail = await configDiagnostics(env, { googleTokenCheck: async () => 'token-falso', efiTokenCheck: async () => { throw authError; } });
    assert.equal(efiFail.efiToken, false);
    assert.equal(efiFail.efiTokenStatus, 401);
    assert.equal(efiFail.efiTokenErrorKind, 'unauthorized');
    assert.equal(JSON.stringify(efiFail).includes('secreto'), false);
    for (const [status, kind] of [[400, 'bad_request'], [403, 'forbidden'], [429, 'rate_limited'], [503, 'server_error']]) {
      const err = new Error('detalhe-falso');
      err.status = status;
      const diag = await configDiagnostics(env, { googleTokenCheck: async () => 'token-falso', efiTokenCheck: async () => { throw err; } });
      assert.equal(diag.efiTokenStatus, status);
      assert.equal(diag.efiTokenErrorKind, kind);
      assert.equal(JSON.stringify(diag).includes('detalhe'), false);
    }
    for (const [code, kind] of [['CERT_HAS_EXPIRED', 'tls'], ['ECONNRESET', 'network'], ['ETIMEDOUT', 'timeout']]) {
      const err = new Error('detalhe-falso');
      err.code = code;
      const diag = await configDiagnostics(env, { googleTokenCheck: async () => 'token-falso', efiTokenCheck: async () => { throw err; } });
      assert.equal(diag.efiTokenStatus, 0);
      assert.equal(diag.efiTokenErrorKind, kind);
    }
    const revoked = await configDiagnostics(env, { googleTokenCheck: async () => { throw new Error('revogada'); } });
    assert.equal(revoked.firebaseServiceAccount, true);
    assert.equal(revoked.firebaseToken, false);
    const wrongProject = await configDiagnostics(
      { ...env, FIREBASE_SERVICE_ACCOUNT_JSON: JSON.stringify({ ...sa, project_id: 'outro' }) },
      { googleTokenCheck: async () => 'token-falso' });
    assert.equal(wrongProject.firebaseServiceAccount, false);
    assert.equal(wrongProject.firebaseToken, false);
    // Nome da variável digitado errado no painel: JSON válido em outra
    // variável é reconhecido, sem expor nome nem valor.
    const { FIREBASE_SERVICE_ACCOUNT_JSON: _omit, ...envSemNomeCerto } = env;
    const misnamed = await configDiagnostics(
      { ...envSemNomeCerto, FIREBASE_SERVICE_ACOUNT_JSON: JSON.stringify(sa) },
      { googleTokenCheck: async () => 'token-falso' });
    assert.equal(misnamed.firebaseServiceAccount, true);
    assert.equal(misnamed.firebaseToken, true);
    assert.equal(JSON.stringify(misnamed).includes('falso'), false);
    // Valor inválido no nome certo, JSON válido em outra variável: reconhece.
    const invalidDirect = await configDiagnostics(
      { ...env, FIREBASE_SERVICE_ACCOUNT_JSON: 'FIREBASE_SERVICE_ACCOUNT_JSON', OUTRA_VARIAVEL: JSON.stringify(sa) },
      { googleTokenCheck: async () => 'token-falso' });
    assert.equal(invalidDirect.firebaseServiceAccount, true);
    // Outro projeto em outra variável continua recusado.
    const wrongProjectOtherVar = await configDiagnostics(
      { ...envSemNomeCerto, OUTRA_VARIAVEL: JSON.stringify({ ...sa, project_id: 'outro' }) },
      { googleTokenCheck: async () => 'token-falso' });
    assert.equal(wrongProjectOtherVar.firebaseServiceAccount, false);
    assert.equal(wrongProjectOtherVar.firebaseToken, false);
    // Valor inválido em qualquer variável: recusado.
    const invalid = await configDiagnostics(
      { ...envSemNomeCerto, OUTRA_VARIAVEL: '{nao-e-json' },
      { googleTokenCheck: async () => 'token-falso' });
    assert.equal(invalid.firebaseServiceAccount, false);
    assert.equal(invalid.firebaseToken, false);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('seleção PF/PJ: padrão e inválido ficam PF; PJ usa só dados PJ', async () => {
  const base = {
    EFI_CLIENT_ID: 'id-pf-falso', EFI_CLIENT_SECRET: 'segredo-pf-falso', EFI_PIX_KEY: 'chave-pf-falsa',
    EFI_PJ_CLIENT_ID: 'id-pj-falso', EFI_PJ_CLIENT_SECRET: 'segredo-pj-falso', EFI_PJ_PIX_KEY: 'chave-pj-falsa',
    EFI_CERT_PATH: '/nao-existe/cert.pem', EFI_KEY_PATH: '/nao-existe/key.pem',
    EFI_PJ_CERT_PATH: '/nao-existe/cert-pj.pem', EFI_PJ_KEY_PATH: '/nao-existe/key-pj.pem',
  };
  assert.equal(efiAccountConfig(base).activeAccount, 'pf');
  assert.equal(efiAccountConfig({ ...base, EFI_ACTIVE_ACCOUNT: 'outra' }).activeAccount, 'pf');
  assert.equal(efiAccountConfig({ ...base, EFI_ACTIVE_ACCOUNT: 'outra' }).activeAccountValid, false);
  const pj = efiAccountConfig({ ...base, EFI_ACTIVE_ACCOUNT: ' PJ ' });
  assert.equal(pj.activeAccount, 'pj');
  assert.equal(pj.active.clientId, 'id-pj-falso');
  assert.equal(pj.active.pixKey, 'chave-pj-falsa');
  assert.equal(pj.active.certPath, '/nao-existe/cert-pj.pem');

  const diag = await configDiagnostics({ ...base, EFI_ACTIVE_ACCOUNT: 'pj' }, {});
  assert.equal(diag.efiActiveAccount, 'pj');
  assert.equal(diag.efiClientId, true);
  assert.equal(diag.efiPjClientId, true);
  assert.equal(diag.efiPjConfigured, false); // certificado PJ falso/ausente
  assert.equal(JSON.stringify(diag).includes('falso'), false);
  assert.equal(JSON.stringify(diag).includes('falsa'), false);

  const order = {
    paymentChannel: 'aplicativo', payment: 'Pix pelo aplicativo (QR Code)', status: 'novo',
    paymentStatus: 'aguardando-provedor', totalCents: 1000, companyId: 'loja1',
  };
  let chargeBody = null;
  const created = await createCharge({ ...base, EFI_ACTIVE_ACCOUNT: 'pj' }, 'pedido-pj', {
    fsGet: async coll => coll === 'orders' ? order : null,
    fsCommit: async () => {},
    efiJson: async (path, init) => {
      if (init?.method === 'PUT') { chargeBody = JSON.parse(init.body); return { status: 'ATIVA', chave: 'chave-pj-falsa', valor: { original: '10.00' }, pixCopiaECola: 'copia-pj' }; }
      throw new Error('inesperado ' + path);
    },
  });
  assert.equal(created.status, 200);
  assert.equal(chargeBody.chave, 'chave-pj-falsa');

  const paid = await markPaid({ ...base, EFI_ACTIVE_ACCOUNT: 'pj' }, 'txid-pj', {
    efiJson: async () => ({ status: 'CONCLUIDA', chave: 'chave-pf-falsa', valor: { original: '10.00' } }),
    fsGet: async () => null, fsQueryEquals: async () => [], fsCommit: async () => {},
  });
  assert.deepEqual(paid, { ignored: 'chave divergente' });
});

test('webhook automático: desligado não cadastra; ligado cadastra uma vez', async () => {
  let calls = 0;
  const deps = { registerWebhook: async () => { calls++; return { ok: true }; } };
  const base = {
    EFI_ENV: 'producao', PUBLIC_BASE_URL: 'https://exemplo.onrender.com',
    WEBHOOK_SECRET: 'segredo-webhook-falso', EFI_PIX_KEY: 'chave-pix-falsa',
    EFI_CERT_PATH: '/nao-existe/cert.pem', EFI_KEY_PATH: '/nao-existe/key.pem',
  };
  const off = await ensureWebhookRegistered({ ...base, PAYMENTS_ENABLED: 'false' }, deps);
  assert.deepEqual(off, { webhookRegistered: false, webhookErrorKind: 'payments_disabled' });
  assert.equal(calls, 0);

  const env = { ...base, PAYMENTS_ENABLED: 'true' };
  const [a, b] = await Promise.all([ensureWebhookRegistered(env, deps), ensureWebhookRegistered(env, deps)]);
  assert.deepEqual(a, { webhookRegistered: true, webhookErrorKind: 'none' });
  assert.deepEqual(b, a);
  const again = await ensureWebhookRegistered(env, deps);
  assert.deepEqual(again, a);
  assert.equal(calls, 1);
  const diag = await configDiagnostics(env, {});
  assert.equal(diag.webhookRegistered, true);
  assert.equal(diag.webhookErrorKind, 'none');
  const text = JSON.stringify(diag);
  assert.equal(text.includes('segredo-webhook-falso'), false);
  assert.equal(text.includes('chave-pix-falsa'), false);
  assert.equal(text.includes('hmac'), false);
});
test('webhook automático: falha não derruba o health', async () => {
  const env = {
    PAYMENTS_ENABLED: 'true', EFI_ENV: 'producao',
    PUBLIC_BASE_URL: 'https://falha.onrender.com',
    WEBHOOK_SECRET: 'segredo-falha-falso', EFI_PIX_KEY: 'chave-falha-falsa',
    EFI_CERT_PATH: '/nao-existe/cert.pem', EFI_KEY_PATH: '/nao-existe/key.pem',
  };
  let calls = 0;
  const deps = {
    registerWebhook: async () => {
      calls++;
      const err = new Error('corpo-secreto-falso');
      err.status = 401;
      throw err;
    },
  };
  const result = await ensureWebhookRegistered(env, deps);
  assert.deepEqual(result, { webhookRegistered: false, webhookErrorKind: 'unauthorized' });
  assert.equal(calls, 1);
  await withServer(env, deps, async base => {
    const h = await fetch(base + '/health');
    assert.equal(h.status, 200);
    const body = await h.json();
    assert.equal(body.paymentsEnabled, true);
    assert.equal(body.config.webhookRegistered, false);
    assert.equal(body.config.webhookErrorKind, 'unauthorized');
    assert.equal(JSON.stringify(body).includes('secreto'), false);
    assert.equal(JSON.stringify(body).includes('hmac'), false);
  });
  // Dentro da janela de 60s não bate de novo na Efí a cada health.
  assert.equal(calls, 1);
  assert.deepEqual(webhookDiagnostics(env), result);
});
test('status reconsulta a Efí antes de marcar pago', async () => {
  let order = {
    paymentStatus: 'aguardando-pagamento', paymentChargeId: 'txid-teste',
    paymentCopyPaste: 'copia', paymentExpiresAt: new Date(Date.now() + 3600 * 1000).toISOString(),
  };
  const seen = [];
  const deps = {
    fsGet: async () => order,
    markPaid: async txid => {
      seen.push(txid);
      order = { ...order, paymentStatus: 'pago', paymentCopyPaste: '' };
      return { ok: true };
    },
  };
  const r = await getStatus({}, 'pedido1', deps);
  assert.deepEqual(seen, ['txid-teste']);
  assert.equal(r.status, 200);
  assert.equal(r.body.paymentStatus, 'pago');
  assert.equal(r.body.copyPaste, '');

  // Efí fora do ar: devolve aguardando, sem derrubar a consulta.
  const waiting = {
    paymentStatus: 'aguardando-pagamento', paymentChargeId: 'txid-teste',
    paymentCopyPaste: 'copia', paymentExpiresAt: new Date(Date.now() + 3600 * 1000).toISOString(),
  };
  const r2 = await getStatus({}, 'pedido1', {
    fsGet: async () => waiting,
    markPaid: async () => { throw new Error('efi fora'); },
  });
  assert.equal(r2.body.paymentStatus, 'aguardando-pagamento');
  assert.equal(r2.body.copyPaste, 'copia');

  // Cobrança removida/expirada na Efí: marca expirado para gerar novo QR.
  let expired = { ...waiting, paymentExpiresAt: new Date(Date.now() - 1000).toISOString() };
  const writes = [];
  const r3 = await getStatus({}, 'pedido1', {
    fsGet: async () => expired,
    markPaid: async () => ({ ignored: 'status ATIVA', cobStatus: 'ATIVA' }),
    fsCommit: async w => { writes.push(...w); expired = { ...expired, paymentStatus: 'expirado' }; },
  });
  assert.equal(r3.body.paymentStatus, 'expirado');
  assert.equal(writes.length, 2);
});

test('charges: txid duplicado reaproveita cobrança existente e QR cai para copia-e-cola', async () => {
  const order = { paymentChannel: 'aplicativo', payment: 'Pix pelo aplicativo (QR Code)', status: 'novo', paymentStatus: 'aguardando-provedor', totalCents: 150, paymentAmountCents: 150 };
  const calls = [];
  const r = await createCharge({ EFI_PIX_KEY: 'chave-teste' }, 'pedido-teste', {
    fsGet: async () => order,
    fsCommit: async writes => { calls.push(['commit', writes.length]); },
    efiJson: async (path, init = {}) => {
      calls.push([init.method || 'GET', path]);
      if (init.method === 'PUT') { const e = new Error('efi 409'); e.status = 409; e.efiNome = 'txid_duplicado'; throw e; }
      if (path.startsWith('/v2/cob/')) return { status: 'ATIVA', chave: 'chave-teste', valor: { original: '1.50' }, loc: { id: 7 }, pixCopiaECola: 'copia-existente' };
      const e = new Error('efi 500'); e.status = 500; throw e;
    },
  });
  assert.equal(r.status, 200);
  assert.equal(r.body.copyPaste, 'copia-existente');
  assert.equal(lastChargeDiagnostics().lastChargeErrorKind, 'none');
});

test('charges: chave Pix inválida vira categoria segura sem segredo', async () => {
  const order = { paymentChannel: 'aplicativo', payment: 'Pix pelo aplicativo (QR Code)', status: 'novo', paymentStatus: 'aguardando-provedor', totalCents: 150, paymentAmountCents: 150 };
  const r = await createCharge({ EFI_PIX_KEY: 'nao-expor' }, 'pedido-teste-2', {
    fsGet: async () => order,
    fsCommit: async () => {},
    efiJson: async () => { const e = new Error('efi 400'); e.status = 400; e.efiNome = 'chave_invalida'; throw e; },
  });
  assert.equal(r.status, 502);
  assert.equal(r.body.errorKind, 'invalid_pix_key');
  const diag = lastChargeDiagnostics();
  assert.equal(diag.lastChargeStatus, 400);
  assert.equal(diag.lastChargeErrorKind, 'invalid_pix_key');
  assert.equal(diag.lastChargeStage, 'create_cob');
  assert.ok(diag.lastChargeAt);
  assert.ok(!JSON.stringify(diag).includes('nao-expor'));
  assert.deepEqual(classifyChargeError({ status: 403, efiNome: 'acesso_negado' }), { status: 403, kind: 'forbidden' });
});

test('split: cálculo R$ 100 confere com as regras e favorecido exige conta Efí', () => {
  // R$ 100 Pix 1,19%: loja 89,00; comissão líquida 9,81 (11% menos taxa do provedor); taxa 1,19.
  assert.deepEqual(splitCalculation({ totalCents: 10000, companyShareCents: 8900, commissionNetCents: 981, paymentFeeCents: 119 }),
    { companyCents: 8900, platformCents: 1100, commissionNetCents: 981, feeCents: 119 });
  assert.equal(splitCalculation({ totalCents: 10000, companyShareCents: 9000, commissionNetCents: 981, paymentFeeCents: 119 }), null);
  assert.deepEqual(efiFavorecido({ efiDocumento: '12345678909', efiConta: '1234567' }), { cpf: '12345678909', conta: '1234567' });
  assert.equal(efiFavorecido({ storePixKey: 'loja@exemplo.com' }), null);
  assert.equal(efiFavorecido({ efiDocumento: '123', efiConta: '1234567' }), null);
});

test('charges: loja com conta Efí divide na hora; sem Pix marca falta', async () => {
  const order = { companyId: 'loja1', paymentChannel: 'aplicativo', payment: 'Pix pelo aplicativo (QR Code)', status: 'novo', paymentStatus: 'aguardando-provedor', totalCents: 10000, paymentAmountCents: 10000, companyShareCents: 8900, commissionNetCents: 981, paymentFeeCents: 119 };
  const calls = []; let saved = null;
  const r = await createCharge({ EFI_PIX_KEY: 'chave-teste' }, 'pedido-split', {
    fsGet: async coll => coll === 'companyPrivate' ? { storePixKey: 'loja@exemplo.com', efiDocumento: '12345678909', efiConta: '1234567' } : order,
    fsCommit: async writes => { saved = writes[0].fields; },
    efiJson: async (path, init = {}) => {
      calls.push([init.method || 'GET', path, init.body || '']);
      if (path === '/v2/gn/split/config') return { id: 'split123' };
      if (path.includes('/vinculo/')) return {};
      return { status: 'ATIVA', chave: 'chave-teste', valor: { original: '100.00' }, pixCopiaECola: 'copia' };
    },
  });
  assert.equal(r.status, 200);
  assert.equal(saved.splitStatus, 'dividido-na-hora');
  assert.equal(saved.splitCompanyCents, 8900);
  assert.ok(calls.some(c => c[1].includes('/vinculo/split123')));
  const cfg = JSON.parse(calls.find(c => c[1] === '/v2/gn/split/config')[2]);
  assert.equal(cfg.split.repasses[0].valor, '89.00');
  assert.equal(cfg.split.minhaParte.valor, '11.00');
  assert.equal(cfg.split.divisaoTarifa, 'assumir_total');

  let saved2 = null;
  const r2 = await createCharge({ EFI_PIX_KEY: 'chave-teste' }, 'pedido-sem-pix', {
    fsGet: async coll => coll === 'companyPrivate' ? null : order,
    fsCommit: async writes => { saved2 = writes[0].fields; },
    efiJson: async () => ({ status: 'ATIVA', chave: 'chave-teste', valor: { original: '100.00' }, pixCopiaECola: 'copia' }),
  });
  assert.equal(r2.status, 200);
  assert.equal(saved2.splitStatus, 'falta-pix-loja');
});

const paidOrder = (extra = {}) => ({
  id: 'pedido-repasse', companyId: 'loja1', status: 'novo', paymentStatus: 'pago',
  totalCents: 10000, paymentAmountCents: 10000, companyShareCents: 8900,
  commissionNetCents: 981, paymentFeeCents: 119, items: [], ...extra,
});

test('repasse loja: desligado não agenda nem envia; split não repassa de novo', async () => {
  let commits = 0, sends = 0;
  const deps = { fsCommit: async () => { commits++; }, efiJson: async () => { sends++; } };
  const off = await scheduleStorePayout({ PAYMENTS_ENABLED: 'true' }, paidOrder(), deps);
  assert.equal(off.skipped, 'disabled');
  const split = await scheduleStorePayout(
    { PAYMENTS_ENABLED: 'true', AUTO_STORE_PAYOUT_ENABLED: 'true' },
    paidOrder({ splitStatus: 'dividido-na-hora' }), deps);
  assert.equal(split.skipped, 'split');
  assert.equal(commits, 0);
  assert.equal(sends, 0);
  assert.match(payoutIdEnvioForOrder('pedido-repasse'), /^[A-Za-z0-9]{1,35}$/);
  assert.equal(payoutIdEnvioForOrder('pedido-repasse'), payoutIdEnvioForOrder('pedido-repasse'));
});

test('repasse loja: agenda ~1 min e envia uma vez a parte líquida da loja', async () => {
  const env = { PAYMENTS_ENABLED: 'true', AUTO_STORE_PAYOUT_ENABLED: 'true', EFI_PIX_KEY: 'chave-plataforma' };
  let order = paidOrder();
  const sends = [];
  let timerFn = null, timerMs = null;
  const deps = {
    fsGet: async coll => coll === 'companyPrivate' ? { storePixKey: 'loja@exemplo.com' } : order,
    fsCommit: async writes => { order = { ...order, ...writes[0].fields }; },
    setTimeout: (fn, ms) => { timerFn = fn; timerMs = ms; return { unref() {} }; },
    efiJson: async (path, init = {}) => {
      sends.push([path, JSON.parse(init.body)]);
      return { status: 'EM_PROCESSAMENTO', e2eId: 'E123' };
    },
  };
  const r = await scheduleStorePayout(env, order, deps);
  assert.equal(r.scheduled, true);
  assert.equal(r.cents, 8900);
  assert.equal(timerMs, 60000);
  assert.equal(order.storePayoutStatus, 'agendado');
  // Agendar de novo não duplica.
  const again = await scheduleStorePayout(env, order, deps);
  assert.equal(again.skipped, 'ja_agendado');
  timerFn();
  await new Promise(resolve => setTimeout(resolve, 10));
  assert.equal(sends.length, 1);
  assert.equal(sends[0][0], '/v3/gn/pix/' + payoutIdEnvioForOrder('pedido-repasse'));
  assert.equal(sends[0][1].valor, '89.00');
  assert.equal(sends[0][1].favorecido.chave, 'loja@exemplo.com');
  assert.equal(order.storePayoutStatus, 'enviado');
  // Executar de novo não envia outra vez.
  const dup = await executeStorePayout(env, 'pedido-repasse', deps);
  assert.equal(dup.skipped, 'ja_enviado');
  assert.equal(sends.length, 1);
  // Webhook reconsulta na Efí e fecha como realizado.
  const wh = await handleStorePayoutWebhook(env, order.storePayoutIdEnvio, {
    ...deps,
    fsQueryEquals: async () => [order],
    efiJson: async () => ({ status: 'REALIZADO', valor: '89.00', endToEndId: 'E123' }),
  });
  assert.equal(wh.ok, true);
  assert.equal(order.storePayoutStatus, 'realizado');
  assert.equal(lastPayoutDiagnostics().lastPayoutErrorKind, 'realizado');
});

test('repasse loja: recusa por limite vira pendente manual, sem reenviar sozinho', async () => {
  const env = { PAYMENTS_ENABLED: 'true', AUTO_STORE_PAYOUT_ENABLED: 'true', EFI_PIX_KEY: 'chave-plataforma' };
  let order = paidOrder({ id: 'pedido-limite', storePayoutStatus: 'agendado', storePayoutCents: 8900 });
  let sends = 0;
  const deps = {
    fsGet: async coll => coll === 'companyPrivate' ? { storePixKey: 'loja@exemplo.com' } : order,
    fsCommit: async writes => { order = { ...order, ...writes[0].fields }; },
    efiJson: async () => {
      sends++;
      const e = new Error('efi 422'); e.status = 422; e.efiNome = 'pagamento_negado'; throw e;
    },
  };
  const r = await executeStorePayout(env, 'pedido-limite', deps);
  assert.equal(r.ok, false);
  assert.equal(r.kind, 'limit_or_denied');
  assert.equal(order.storePayoutStatus, 'pendente-manual');
  assert.equal(order.storePayoutErrorKind, 'limit_or_denied');
  assert.equal(sends, 1);
});

test('markPaid agenda repasse só após pago confirmado', async () => {
  const order = paidOrder({ paymentStatus: 'aguardando-pagamento', paymentChargeId: 'txid1' });
  const scheduled = [];
  const r = await markPaid({ EFI_PIX_KEY: 'chave-plataforma' }, 'txid1', {
    efiJson: async () => ({ status: 'CONCLUIDA', chave: 'chave-plataforma', valor: { original: '100.00' } }),
    fsQueryEquals: async () => [order],
    fsGet: async () => null,
    fsCommit: async () => {},
    scheduleStorePayout: async o => { scheduled.push(o); return { scheduled: true }; },
  });
  assert.equal(r.ok, true);
  assert.equal(scheduled.length, 1);
  assert.equal(scheduled[0].paymentStatus, 'pago');
});


// ---------- Cartão digitado (desligado por padrão, Efí simulada) ----------
const cardEnv = { PAYMENTS_ENABLED: 'true', CARD_PAYMENTS_ENABLED: 'true', EFI_ENV: 'homologacao', EFI_ACCOUNT_ID: 'conta-teste', WEBHOOK_SECRET: 'segredo-teste', PUBLIC_BASE_URL: 'https://exemplo.onrender.com' };
const cardCustomer = {
  name: 'Cliente Teste', cpf: '94271564656', email: 'cliente@exemplo.com', phone: '75999998888',
  birth: '1990-01-01',
  billingAddress: { street: 'Rua Teste', number: '10', neighborhood: 'Centro', zipcode: '44000000', city: 'Feira de Santana', state: 'BA' },
};
function cardOrder(extra = {}) {
  return {
    id: 'pedido-cartao', companyId: 'loja1', payment: 'Cartão pelo aplicativo', paymentChannel: 'aplicativo',
    paymentStatus: 'aguardando-provedor', status: 'novo', totalCents: 10000, paymentAmountCents: 10000,
    hasDigital: false, hasPhysical: true, items: [{ productId: 'p1', name: 'Cola', qty: 2 }],
    companyShareCents: 8900, commissionNetCents: 751, ...extra,
  };
}
function cardDeps(order, efiImpl) {
  const state = { order: { ...order }, writes: [], efiCalls: [] };
  const deps = {
    fsGet: async (coll, id) => {
      if (coll === 'orders' || coll === 'orderTracking') return state.order;
      if (coll === 'companies') return { id, active: true, name: 'Loja Teste' };
      if (coll === 'products') return { id, stockQty: 5 };
      if (coll === 'productDigitalPrivate') return { companyId: 'loja1', digitalKind: 'ebook', contentUrl: 'https://exemplo.com/conteudo', accessInstructions: '' };
      return null;
    },
    fsQueryEquals: async (coll) => coll === 'commissionShares'
      ? [{ id: 'pedido-cartao_owner', orderId: 'pedido-cartao', payoutStatus: 'aguardando', paid: false }]
      : [state.order],
    fsCommit: async writes => {
      state.writes.push(...writes);
      for (const w of writes) if (w.coll === 'orders') Object.assign(state.order, w.fields);
    },
    efiCardJson: async (path, init) => { state.efiCalls.push({ path, init }); return efiImpl(path, init, state); },
  };
  return { state, deps };
}
const cardInput = { orderId: 'pedido-cartao', totalCents: 10000, paymentToken: 'token-teste-123456', tdsIdentifier: 'tds-teste-123', cardMask: 'XXXXXXXXXXXX3991', brand: 'visa', customer: cardCustomer };

test('cartão desligado por padrão: config sem conta e cobrança 503', async () => {
  assert.equal(cardEnabled({}), false);
  assert.equal(cardEnabled({ PAYMENTS_ENABLED: 'true' }), false);
  assert.deepEqual(cardConfig({ EFI_ACCOUNT_ID: 'conta-teste' }), { enabled: false, environment: 'sandbox' });
  const r = await createCardCharge({ PAYMENTS_ENABLED: 'true' }, cardInput, {});
  assert.equal(r.status, 503);
  assert.equal(r.body.errorKind, 'card_disabled');
  assert.equal(cardConfig(cardEnv).enabled, true);
  assert.equal(cardConfig(cardEnv).installments, 1);
});
test('validação do titular: CPF com dígito verificador e endereço', () => {
  assert.equal(validCpf('94271564656'), true);
  assert.equal(validCpf('11111111111'), false);
  assert.equal(validCpf('94271564657'), false);
  assert.ok(validateCardCustomer(cardCustomer).customer);
  assert.ok(validateCardCustomer({ ...cardCustomer, cpf: '123' }).error);
  assert.ok(validateCardCustomer({ ...cardCustomer, billingAddress: { street: 'Rua' } }).error);
});
test('cartão aprovado 1x: pago, aguardando liquidação, estoque baixa, 48h só na liquidação', async () => {
  const { state, deps } = cardDeps(cardOrder(), async () => ({ charge_id: 123, status: 'approved', total: 10000, installments: 1 }));
  const r = await createCardCharge(cardEnv, cardInput, deps);
  assert.equal(r.status, 200);
  assert.equal(r.body.paymentStatus, 'pago');
  assert.equal(r.body.settlementStatus, 'aguardando-liquidacao');
  const payload = JSON.parse(state.efiCalls[0].init.body);
  assert.equal(state.efiCalls[0].path, '/v1/charge/card');
  assert.equal(payload.installments, 1);
  assert.equal(payload.items[0].value, 10000);
  assert.equal(payload.payment_token, 'token-teste-123456');
  assert.ok(payload.tds_info.tds_identifier);
  assert.ok(payload.metadata.notification_url.includes('/card/notification?hmac='));
  assert.equal(JSON.stringify(payload).includes('3991'), false);
  assert.equal(state.order.paymentStatus, 'pago');
  assert.equal(state.order.cardLast4, '3991');
  assert.ok(state.writes.some(w => w.coll === 'products' && w.fields.stockQty === 3));
  const share = state.writes.find(w => w.coll === 'commissionShares');
  assert.equal(share.fields.payoutStatus, 'aguardando-liquidacao');
  assert.equal(share.fields.dueAt, null);
  // Repetição: não cria outra cobrança na Efí.
  const again = await createCardCharge(cardEnv, cardInput, deps);
  assert.equal(again.body.duplicate, true);
  assert.equal(state.efiCalls.filter(c => c.path === '/v1/charge/card').length, 1);
});
test('cartão aprovado libera digital; recusado não libera', async () => {
  const digital = cardOrder({ hasDigital: true, hasPhysical: false, digitalStatus: 'aguardando-pagamento', items: [{ productId: 'd1', name: 'Ebook', qty: 1, productType: 'digital' }] });
  const ok = cardDeps(digital, async () => ({ charge_id: 124, status: 'approved', total: 10000 }));
  const r1 = await createCardCharge(cardEnv, cardInput, ok.deps);
  assert.equal(r1.body.paymentStatus, 'pago');
  assert.equal(ok.state.order.digitalStatus, 'liberado');
  assert.ok(ok.state.writes.some(w => w.coll === 'digitalDeliveries'));
  const no = cardDeps({ ...digital }, async () => ({ charge_id: 125, status: 'unpaid', total: 10000 }));
  const r2 = await createCardCharge(cardEnv, cardInput, no.deps);
  assert.equal(r2.body.paymentStatus, 'recusado');
  assert.notEqual(no.state.order.digitalStatus, 'liberado');
  assert.equal(no.state.writes.some(w => w.coll === 'digitalDeliveries'), false);
});
test('cartão 3DS waiting devolve desafio e status reconsulta até aprovar', async () => {
  let chargeStatus = 'waiting';
  const { state, deps } = cardDeps(cardOrder(), async path => path === '/v1/charge/card'
    ? { charge_id: 126, status: 'waiting', total: 10000, tds_challenge: { html_template: '<html>desafio</html>' } }
    : { data: { charge_id: 126, status: chargeStatus, total: 10000 } });
  const r = await createCardCharge(cardEnv, cardInput, deps);
  assert.equal(r.body.paymentStatus, 'aguardando-autenticacao');
  assert.equal(r.body.tdsChallenge.html_template, '<html>desafio</html>');
  chargeStatus = 'approved';
  const st = await getCardStatus(cardEnv, 'pedido-cartao', deps);
  assert.equal(st.body.paymentStatus, 'pago');
  assert.equal(st.body.settlementStatus, 'aguardando-liquidacao');
  assert.equal(state.order.paymentStatus, 'pago');
});
test('cartão total divergente e titular inválido não chamam a Efí', async () => {
  const { state, deps } = cardDeps(cardOrder(), async () => ({ charge_id: 127, status: 'approved', total: 10000 }));
  const r1 = await createCardCharge(cardEnv, { ...cardInput, totalCents: 9999 }, deps);
  assert.equal(r1.status, 409);
  assert.equal(r1.body.errorKind, 'amount_mismatch');
  const r2 = await createCardCharge(cardEnv, { ...cardInput, customer: { ...cardCustomer, cpf: '11111111111' } }, deps);
  assert.equal(r2.status, 400);
  assert.equal(state.efiCalls.length, 0);
  // Efí devolvendo total diferente também não marca pago.
  const bad = cardDeps(cardOrder(), async () => ({ charge_id: 128, status: 'approved', total: 1 }));
  const r3 = await createCardCharge(cardEnv, cardInput, bad.deps);
  assert.equal(r3.status, 409);
  assert.notEqual(bad.state.order.paymentStatus, 'pago');
});
test('liquidação paid inicia fila de 48h; notificação reconsulta a cobrança', async () => {
  const order = cardOrder({ paymentStatus: 'pago', cardStatus: 'approved', cardChargeId: '129', settlementStatus: 'aguardando-liquidacao' });
  const { state, deps } = cardDeps(order, async path => path.startsWith('/v1/notification/')
    ? { data: [{ identifiers: { charge_id: 129 }, status: { current: 'paid' } }] }
    : { data: { charge_id: 129, status: 'paid', total: 10000 } });
  const r = await handleCardNotification(cardEnv, 'token-notificacao', deps);
  assert.equal(r.paymentStatus, 'pago');
  assert.equal(r.settlementStatus, 'liquidado');
  assert.equal(state.order.settlementStatus, 'liquidado');
  const share = state.writes.find(w => w.coll === 'commissionShares');
  assert.equal(share.fields.payoutStatus, 'pendente');
  assert.ok(share.fields.dueAt instanceof Date);
  assert.match(cardNotificationHmac('segredo-teste'), /^[0-9a-f]{64}$/);
});

test('orçamento de serviço não aceito não gera cobrança Pix nem cartão', async () => {
  const order = { paymentChannel: 'aplicativo', payment: 'Pix pelo aplicativo (QR Code)', status: 'novo', paymentStatus: 'aguardando-orcamento', quoteStatus: 'respondido', quoteAmountCents: 15000, totalCents: 0, paymentAmountCents: 0 };
  let efiCalls = 0;
  const r = await createCharge({ EFI_PIX_KEY: 'chave-teste' }, 'orcamento-teste', {
    fsGet: async () => order,
    fsCommit: async () => {},
    efiJson: async () => { efiCalls++; throw new Error('não devia chamar'); },
  });
  assert.equal(r.status, 409);
  assert.equal(r.body.errorKind, 'quote_not_accepted');
  assert.equal(efiCalls, 0);
  const card = cardDeps(cardOrder({ quoteStatus: 'pendente', paymentStatus: 'aguardando-orcamento', totalCents: 0 }), async () => { efiCalls++; throw new Error('não devia chamar'); });
  const r2 = await createCardCharge(cardEnv, { ...cardInput, totalCents: 0 }, card.deps);
  assert.equal(r2.status, 409);
  assert.equal(r2.body.errorKind, 'quote_not_accepted');
  assert.equal(efiCalls, 0);
});
