import test from 'node:test';
import assert from 'node:assert/strict';
import { parseCheckoutResponse } from '../src/api/client.js';

test('parses successful checkout response', () => {
  const res = parseCheckoutResponse({ ok: true, order_id: 'ord-9', total: 42 });
  assert.equal(res.orderId, 'ord-9');
});

test('maps OUT_OF_STOCK error code cleanly', () => {
  assert.throws(() => parseCheckoutResponse({ ok: false, error_code: 'OUT_OF_STOCK' }), /out of stock/i);
});
