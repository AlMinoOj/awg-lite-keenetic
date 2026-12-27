// The panel is one file without a build step, so its functions are taken from
// the page itself. Run: node --test tests/panel.test.mjs
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const page = readFileSync(new URL('../internal/web/index.html', import.meta.url), 'utf8');
const script = [...page.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1]).join('\n');

function take(name) {
  const m = script.match(new RegExp(`^function ${name}\\([\\s\\S]*?^}`, 'm')) || script.match(new RegExp(`^const ${name}=.*$`, 'm'));
  assert.ok(m, `${name} is not in the page`);
  return new Function(`${m[0]}\nreturn ${name}`)();
}

test('the script of the page parses', () => { new Function(script); });

test('an edit sends only what the user changed', () => {
  const patch = take('editPatch');
  const base = {name: 'a', mtu: 0, endpoint: '1.1.1.1:500', profile: 'awg3.1', overrides: {jc: '5'}};
  assert.deepEqual(patch(base, structuredClone(base)), {});
  assert.deepEqual(patch(base, {...base, name: 'b'}), {name: 'b'});
  assert.deepEqual(patch(base, {...base, overrides: {}}), {overrides: {}});
  assert.deepEqual(patch(base, {...base, mtu: 1280, config: '[Interface]'}), {mtu: 1280, config: '[Interface]'});
});

test('an empty number is sent as null, zero stays zero', () => {
  const num = take('num');
  assert.equal(num({value: ' '}), null);
  assert.equal(num({value: '0'}), 0);
  assert.equal(num({value: '1.5'}), 1.5);
});

test('the progress of a search', () => {
  const [percent, progress] = [take('percent'), take('progress')];
  assert.equal(percent({done: 0, total: 0, good: 0}), null);
  assert.equal(progress(undefined), '');
  assert.equal(percent({done: 28, total: 112, good: 1}), 25);
  assert.equal(progress({done: 28, total: 112, good: 1}), '28/112, рабочих 1');
});
