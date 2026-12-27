// The panel is one file without a build step. Its first script, the model,
// does not touch the page, so it is run here as it is; the router is a function.
// Run: node --test tests/panel.test.mjs
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const page = readFileSync(new URL('../internal/web/index.html', import.meta.url), 'utf8');
const model = page.match(/<script id="model">([\s\S]*?)<\/script>/)[1];
const view = page.match(/<script>([\s\S]*?)<\/script>/)[1];
const names = [...model.matchAll(/^(?:async )?(?:function|const) (\w+)/gm)].map(m => m[1]);
const {createPanel, hostOf, speedText, chartTop, STATUS, SETTINGS, FIELD, within, percent, progress, worstOf, byUrgency} =
  new Function(`${model}\nreturn {${names}}`)();

const tunnel = (id, status = 'up') => ({id, name: 'T' + id, status, iface: 'awg' + id});

// A router whose answers the test gives when it wants to.
function router(state) {
  const calls = [];
  const request = (method, url, body) => new Promise((resolve, reject) => {
    if (method === 'GET' && state) return resolve(structuredClone(state));
    calls.push({method, url, body, resolve, reject});
  });
  return {calls, request};
}

test('the scripts parse, and the model leaves the page alone', () => {
  new Function(`${model}\n${view}`);
  assert.doesNotMatch(model, /\b(document|window|localStorage|fetch)\b|\$\(/);
});

test('every handler and element that the page mentions exists', () => {
  const defined = new Set([...names, ...[...view.matchAll(/^(?:async )?(?:function|const) (\w+)/gm)].map(m => m[1])]);
  const dialogs = new Set([...page.matchAll(/<dialog id="(\w+)"/g)].map(m => m[1]));
  for (const [, code] of page.matchAll(/ on(?:click|change|input)="([^"]*)"/g))
    for (const [, name] of code.replace(/\$\{[^}]*\}|'[^']*'/g, '0').matchAll(/(?<![\w.$])([a-z$]\w*)/gi))
      assert.ok(defined.has(name) || dialogs.has(name) || ['$', 'this', 'true'].includes(name), `${name} in ${code}`);
  for (const [, name] of page.matchAll(/\b(d[A-Z]\w*)\.(?:close|showModal)/g)) assert.ok(dialogs.has(name), name);
  const ids = new Set([...page.matchAll(/\bid="(\w+)"/g)].map(m => m[1]));
  for (const [, id] of view.matchAll(/\$\('(\w+)'\)/g)) assert.ok(ids.has(id), `$('${id}')`);
  for (const [id] of SETTINGS) assert.ok(ids.has(id), id);
});

test('an edit sends only what the user changed', async () => {
  const {calls, request} = router({tunnels: [tunnel('1')]});
  const P = createPanel(request);
  await P.refresh();
  const base = {name: 'a', mtu: 0, endpoint: '1.1.1.1:500', profile: 'awg3.1', overrides: {jc: '5'}};
  P.setTab('settings');
  P.openForm(P.cur(), base);
  assert.equal((await P.save(structuredClone(base))).text, 'Изменений нет.');
  for (const [now, want] of [
    [{...base, name: 'b'}, {name: 'b'}],
    [{...base, name: 'b', overrides: {}}, {overrides: {}}], // the name is saved by now
    [{...base, name: 'b', overrides: {}, mtu: 1280, config: '[Interface]'}, {mtu: 1280, config: '[Interface]'}],
  ]) {
    const done = P.save(now);
    const c = calls.pop();
    assert.deepEqual([c.method, c.url, c.body], ['PATCH', '/api/tunnels/1', want]);
    c.resolve({warnings: []});
    assert.deepEqual(await done, {id: '1', name: 'T1', here: true, text: 'Сохранено и применено.', cls: 'o'});
  }
});

test('a late answer says which tunnel it is about', async () => {
  const {calls, request} = router({tunnels: [tunnel('1'), tunnel('2')]});
  const P = createPanel(request);
  await P.refresh();
  P.setTab('settings');
  P.openForm(P.cur(), {name: 'a'});
  const done = P.save({name: 'b'});
  assert.equal(await P.save({name: 'c'}), null, 'one save at a time');
  P.pick('2');
  P.setTab('settings');
  P.openForm(P.cur(), {name: 'x'});
  calls[0].reject(Object.assign(new Error('нет DNS'), {warnings: ['w']}));
  assert.deepEqual(await done, {id: '1', name: 'T1', here: false, text: 'нет DNS\nw', cls: 'e'});
  assert.deepEqual(P.form.base, {name: 'x'}, 'the form open now is another one');
  assert.equal(calls.length, 1);
});

test('the choice of a tunnel', async () => {
  const kept = [];
  const state = {tunnels: [tunnel('1'), tunnel('2', 'error')]};
  const P = createPanel(async () => structuredClone(state), id => kept.push(id), '1');
  await P.refresh();
  assert.equal(P.sel, '1');
  P.setTab('settings');
  P.pick('1');
  assert.equal(P.tab, 'settings', 'a click on the same tunnel changes nothing');
  P.pick('2');
  assert.deepEqual([P.tab, kept], ['overview', ['2']]);
  state.tunnels.pop();
  await P.refresh();
  assert.equal(P.sel, '1', 'the chosen one was deleted');
  state.tunnels.pop();
  await P.refresh();
  assert.equal(P.sel, null);
  state.tunnels.push(tunnel('3'), tunnel('4', 'healing'));
  await P.refresh();
  assert.equal(P.sel, '4', 'the one that needs attention');
});

test('old answers and lost connections', async () => {
  const {calls, request} = router();
  const P = createPanel(request);
  const [a, b] = [P.refresh(), P.refresh()];
  calls[1].resolve({tunnels: [tunnel('new')]});
  await b;
  calls[0].resolve({tunnels: [tunnel('old')]});
  await a;
  assert.equal(P.S.tunnels[0].id, 'new');
  const c = P.refresh();
  calls[2].reject(new TypeError('Failed to fetch'));
  await c;
  assert.equal(P.problem, 'роутер не отвечает');
  const d = P.refresh();
  calls[3].reject(new Error('панель открыта по незнакомому имени'));
  await d;
  assert.equal(P.problem, 'панель открыта по незнакомому имени');
  const e = P.refresh();
  calls[4].resolve({tunnels: []});
  await e;
  assert.equal(P.problem, '');
});

test('settings survive a round trip through their inputs', () => {
  const values = {number: [0, 2.5], text: ['', 'a'], lines: [[], ['a.ru', 'b.ru']], hosts: [[], ['x.org', 'y.org']], flag: [true, false], unflag: [true, false]};
  for (const [, key, type] of SETTINGS) for (const v of values[type]) assert.deepEqual(FIELD[type].read(FIELD[type].show(v)), v, key);
  assert.equal(FIELD.number.read(' '), null);
  assert.deepEqual(FIELD.hosts.read(' a.org,b.org;  https://C.org:8443/x\n'), ['a.org', 'b.org', 'c.org']);
  assert.equal(hostOf('панель.рф'), 'xn--80aksgi6f.xn--p1ai');
  assert.equal(new Set(SETTINGS.map(s => s[1])).size, SETTINGS.length);
});

test('numbers are corrected as the router does it', () => {
  const files = {min: 1, max: 5, default: 2, zero: 2}, loss = {min: 1, max: 100, default: 30, zero: 1}, pause = {min: 0, max: 86400, default: 60, zero: 60};
  for (const [l, v, want] of [[files, '', 2], [files, '-3', 2], [files, '9', 5], [files, '3', 3], [loss, '0', 1], [loss, ' ', 30], [pause, '0', 0], [pause, '-5', 0]])
    assert.equal(within(l, v), want, `${v} in ${JSON.stringify(l)}`);
});

test('statuses', () => {
  assert.equal(worstOf([tunnel('1'), tunnel('2', 'healing'), tunnel('3', 'error')]), 'error');
  assert.equal(worstOf([tunnel('1', 'connecting')]), 'down');
  assert.deepEqual(byUrgency([tunnel('1', 'down'), tunnel('2'), tunnel('3', 'nonsense'), tunnel('4', 'degraded')]).map(t => t.id), ['4', '2', '1', '3']);
  for (const [k, s] of Object.entries(STATUS)) assert.ok(s.ru && s.count(1) && s.count(2) && s.color, k);
  for (const k of ['error', 'healing', 'degraded', 'up', 'down']) assert.match(STATUS[k].icon, /^#[0-9A-F]{6}$/);
});

test('the progress of a search', () => {
  assert.equal(percent({done: 0, total: 0, good: 0}), null);
  assert.equal(progress(undefined), '');
  assert.equal(percent({done: 28, total: 112, good: 1}), 25);
  assert.equal(progress({done: 28, total: 112, good: 1}), '28/112, рабочих 1');
});

test('the outside address is asked for, hidden again, and forgotten', async () => {
  const {calls, request} = router({tunnels: [{...tunnel('1'), endpoint: 'a:1'}]});
  let kept = null, shows = 0;
  const session = {load: () => kept, save: v => { kept = structuredClone(v); }}, show = () => shows++;
  let P = createPanel(request, () => {}, null, session);
  await P.refresh();
  assert.equal(P.exitOf(P.cur()).state, 'hidden');
  let done = P.toggleExit(P.cur(), show);
  assert.equal(P.exitOf(P.cur()).state, 'wait');
  await P.toggleExit(P.cur(), show);
  assert.equal(calls.length, 1, 'one question at a time');
  assert.equal(calls[0].url, '/api/tunnels/1/ip');
  calls[0].resolve({ip: '198.51.100.7'});
  await done;
  assert.deepEqual([P.exitOf(P.cur()).text, shows], ['198.51.100.7', 2]);
  P = createPanel(request, () => {}, null, session); // the page was reloaded
  await P.refresh();
  assert.equal(P.exitOf(P.cur()).text, '198.51.100.7');
  assert.equal(P.exitOf({...P.cur(), endpoint: 'b:1'}).state, 'hidden', 'another connection, another address');
  await P.toggleExit(P.cur(), show);
  assert.equal(P.exitOf(P.cur()).state, 'hidden');
  assert.deepEqual(kept, {});
  done = P.toggleExit(P.cur(), show);
  calls[1].reject(new Error('туннель не отвечает'));
  await done;
  assert.deepEqual([P.exitOf(P.cur()).state, P.exitOf(P.cur()).text, kept], ['failed', 'туннель не отвечает', {}]);
});

test('a speed test goes down, then up', async () => {
  const {calls, request} = router({tunnels: [tunnel('1')]});
  const P = createPanel(request), texts = [];
  await P.refresh();
  const run = () => P.testSpeed(P.cur(), () => texts.push(P.speeds['1'].text));
  const step = () => new Promise(r => setTimeout(r));
  let done = run();
  await run();
  assert.equal(calls.length, 1, 'one test at a time');
  calls[0].resolve({mbps: 87.4});
  await step();
  assert.deepEqual(calls.map(c => c.body), [{up: false}, {up: true}]);
  calls[1].resolve({mbps: 4.12});
  await done;
  assert.deepEqual(texts, ['Измеряю приём…', 'Приём 87 Мбит/с, измеряю отдачу…', 'Приём 87 Мбит/с, отдача 4,1 Мбит/с']);
  done = run();
  calls[2].resolve({mbps: 0.5});
  await step();
  calls[3].reject(new Error('x'));
  await done;
  assert.equal(P.speeds['1'].text, 'Приём 500 Кбит/с, отдачу измерить не удалось');
  done = run();
  calls[4].reject(new Error('туннель не запущен'));
  await done;
  assert.deepEqual(P.speeds['1'], {busy: false, text: 'туннель не запущен'});
});

test('speeds and the top of the chart', () => {
  assert.deepEqual([0, 1000, 125000, 4_250_000].map(speedText), ['0 Кбит/с', '8 Кбит/с', '1,0 Мбит/с', '34 Мбит/с']);
  for (const [max, top] of [[0, 0.03], [0.4, 0.6], [2, 3], [34, 60], [61, 150], [150, 150]]) assert.ok(Math.abs(chartTop(max) - top) < 1e-9, `${max}: ${chartTop(max)}`);
});
