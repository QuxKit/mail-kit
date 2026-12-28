// parseAddress: the string forms, and that a hostile string costs nothing.

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { parseAddress, splitNameAddr } from '../src/address.ts';
import { MailError } from '../src/errors.ts';

/** The expression `splitNameAddr` replaced. Correct, but cubic on a run of
 *  blanks; kept here as the reference for what the forms mean, and only ever
 *  run on short strings. */
const REFERENCE = /^\s*(?:"([^"]*)"|([^<]*?))\s*<([^<>]+)>\s*$/;

function reference(input: string): { name: string; addr: string } | null {
  const m = REFERENCE.exec(input);
  return m ? { name: m[1] ?? m[2] ?? '', addr: m[3] ?? '' } : null;
}

function reasonOf(input: string): string {
  try {
    parseAddress(input);
  } catch (err) {
    if (err instanceof MailError && err.code === 'invalid_address') return 'invalid_address';
    throw err;
  }
  return 'accepted';
}

describe('parseAddress string forms', () => {
  it('reads a bare address, a named one and a quoted name', () => {
    assert.deepEqual(parseAddress('ada@Example.ORG'), {
      email: 'ada@example.org',
      name: null,
      domain: 'example.org',
    });
    assert.deepEqual(parseAddress('  Ada Lovelace  <ada@example.org>  '), {
      email: 'ada@example.org',
      name: 'Ada Lovelace',
      domain: 'example.org',
    });
    assert.equal(parseAddress('"Smith, J." <j@example.org>').name, 'Smith, J.');
    assert.equal(parseAddress('"A <B>" <a@example.org>').name, 'A <B>');
    assert.equal(parseAddress('<ada@example.org>').name, null);
    assert.equal(parseAddress('"" <ada@example.org>').name, null);
    assert.equal(parseAddress('Ada<ada@example.org>').name, 'Ada');
  });

  it('rejects what is not one of the forms', () => {
    for (const bad of ['', '   ', 'Ada <>', 'Ada <a@example.org> x', 'A <b> <a@example.org>', 'a@example.org>']) {
      assert.equal(reasonOf(bad), 'invalid_address', JSON.stringify(bad));
    }
  });

  it('splits every short string as the old expression did', () => {
    const symbols = [' ', '\t', '\n', '"', '<', '>', 'a', '@'];
    let checked = 0;
    const walk = (prefix: string, left: number): void => {
      assert.deepEqual(splitNameAddr(prefix), reference(prefix), JSON.stringify(prefix));
      checked++;
      if (left === 0) return;
      for (const s of symbols) walk(prefix + s, left - 1);
    };
    walk('', 6);
    assert.equal(checked, (8 ** 7 - 1) / 7);
  });

  it('splits strings built from larger pieces as the old expression did', () => {
    const pieces = ['Ada', ' ', '  ', '"', '"Ada B"', '<', '>', '<a@b.example>', ' ', '　', '\r\n', ',', '\\'];
    // Deterministic generator, so a failure names a string that fails again.
    let seed = 0x2f6e2b1;
    const next = (n: number): number => {
      seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
      return seed % n;
    };
    for (let i = 0; i < 200_000; i++) {
      let s = '';
      for (let k = next(9); k > 0; k--) s += pieces[next(pieces.length)];
      assert.deepEqual(splitNameAddr(s), reference(s), JSON.stringify(s));
    }
  });

  it('answers a long hostile string at once', () => {
    // 4,000 blanks took the old expression about ten seconds, and the time
    // grew with the cube of the length, so a regression cannot pass this.
    const n = 200_000;
    const hostile = [
      `${' '.repeat(n)}x`,
      `${' '.repeat(n)}<`,
      `${'"'.repeat(n)}x`,
      `${'<'.repeat(n)}x`,
      `${'>'.repeat(n)}`,
      `${' <'.repeat(n)}>`,
      `x${' '.repeat(n)}<a@example.org`,
      `"${' '.repeat(n)}" ${' '.repeat(n)}x>`,
      `${'\t '.repeat(n)}<a@example.org> x`,
    ];
    for (const input of hostile) {
      const started = performance.now();
      assert.equal(reasonOf(input), 'invalid_address');
      const ms = performance.now() - started;
      assert.ok(ms < 500, `${JSON.stringify(input.slice(0, 12))}… took ${ms.toFixed(0)} ms`);
    }
    const started = performance.now();
    assert.equal(parseAddress(`${' '.repeat(n)}Ada${' '.repeat(n)}<a@example.org>${' '.repeat(n)}`).name, 'Ada');
    assert.ok(performance.now() - started < 500);
  });
});
