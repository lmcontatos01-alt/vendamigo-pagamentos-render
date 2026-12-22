import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  createServer, centsToAmount, amountToCents, txidForOrder,
  timingSafeEqual, toFsValue, fromFsValue, firstPemBlock, webhookHmac,
  configDiagnostics,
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
        efiClientId: false, efiClientSecret: false, efiPixKey: false,
        webhookSecret: false, adminToken: false, publicBaseUrl: false,
        firebaseServiceAccount: false, firebaseToken: false,
        efiCert: false, efiKey: false, efiCertKeyMatch: false, efiCertValidNow: false, efiToken: false,
        efiTokenStatus: 0, efiTokenErrorKind: 'not_checked',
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
      efiClientId: true, efiClientSecret: true, efiPixKey: true,
      webhookSecret: true, adminToken: true, publicBaseUrl: true,
      firebaseServiceAccount: true, firebaseToken: true,
      efiCert: false, efiKey: true, efiCertKeyMatch: false, efiCertValidNow: false, efiToken: false,
      efiTokenStatus: 0, efiTokenErrorKind: 'not_checked',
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
