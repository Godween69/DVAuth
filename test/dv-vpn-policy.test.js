// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import { dvVpnProgressiveDelayMs } from '../src/service.js';

test('DV-VPN progressive delay starts at 20 failures and doubles to a hard 30s cap', () => {
  assert.equal(dvVpnProgressiveDelayMs(0), 0);
  assert.equal(dvVpnProgressiveDelayMs(19), 0);
  assert.equal(dvVpnProgressiveDelayMs(20), 1000);
  assert.equal(dvVpnProgressiveDelayMs(21), 2000);
  assert.equal(dvVpnProgressiveDelayMs(22), 4000);
  assert.equal(dvVpnProgressiveDelayMs(25), 30_000);
  assert.equal(dvVpnProgressiveDelayMs(100), 30_000);
  assert.equal(dvVpnProgressiveDelayMs(20.5), 0);
});
