import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  createServer, centsToAmount, amountToCents, txidForOrder,
  timingSafeEqual, toFsValue, fromFsValue, firstPemBlock, webhookHmac,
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
  await withServer({}, {}, async base => {
    const h = await fetch(base + '/health');
    assert.equal(h.status, 200);
    assert.deepEqual(await h.json(), { ok: true, env: 'homologacao', paymentsEnabled: false });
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
