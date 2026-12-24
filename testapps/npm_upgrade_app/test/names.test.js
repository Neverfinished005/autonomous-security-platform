'use strict';
const test = require('node:test');
const assert = require('node:assert');
const _ = require('lodash');
const { tidy } = require('../src/names');

test('tidy title-cases and dedupes', () => {
  assert.deepStrictEqual(tidy(['ada LOVELACE', 'Ada Lovelace', 'alan turing']), [
    'Ada Lovelace',
    'Alan Turing',
  ]);
});

test('lodash is loaded from the lock', () => {
  assert.strictEqual(typeof _.VERSION, 'string');
});
