import assert from 'node:assert/strict';
import worker from '../src/worker.js';

// In-memory stand-ins for the Worker bindings.
function makeEnv(token) {
  const store = new Map();
  const puts = [];
  return {
    store,
    puts,
    env: {
      SUB_ACCESS_TOKEN: token,
      SUB_STORE: {
        async get(key) {
          return store.has(key) ? store.get(key) : null;
        },
        async put(key, value, opts) {
          puts.push({ key, opts });
          store.set(key, value);
        },
      },
      ASSETS: { fetch: async () => new Response('asset', { status: 200 }) },
    },
  };
}

const call = (env, method, path, { body, auth } = {}) =>
  worker.fetch(
    new Request(`https://sub.example.com${path}`, {
      method,
      headers: {
        'content-type': 'application/json',
        ...(auth ? { authorization: auth } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    }),
    env,
  );

const decodeRaw = async (res) =>
  decodeURIComponent(escape(atob(await res.text()))).split('\n');

const vless =
  'vless://11111111-2222-4333-8444-555555555555@edge.example.com:8443?encryption=none&security=tls&sni=edge.example.com&fp=chrome&alpn=h2%2Chttp%2F1.1&type=xhttp&host=edge.example.com&path=%2Fabc&mode=auto#XH';

// 1. Writes refused when no token is configured on the server.
{
  const { env } = makeEnv(undefined);
  const res = await call(env, 'POST', '/api/fixed/home', { body: { nodeLinks: vless, preferredIps: '1.1.1.1' } });
  assert.equal(res.status, 403);
}

const { env, store, puts } = makeEnv('s3cret');

// 2. Wrong / missing bearer token is rejected.
assert.equal((await call(env, 'POST', '/api/fixed/home', { body: {} })).status, 401);
assert.equal((await call(env, 'POST', '/api/fixed/home', { body: {}, auth: 'Bearer nope' })).status, 401);

// 3. Invalid name rejected.
assert.equal(
  (await call(env, 'POST', '/api/fixed/bad%20name', { body: { nodeLinks: vless, preferredIps: '1.1.1.1' }, auth: 'Bearer s3cret' })).status,
  400,
);

// 4. First write needs nodeLinks + IPs; stored without TTL.
{
  const res = await call(env, 'POST', '/api/fixed/home', {
    auth: 'Bearer s3cret',
    body: { nodeLinks: vless, preferredIps: '104.16.1.2#HK1\n104.16.1.3#HK2' },
  });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.counts.outputNodes, 2);
  assert.ok(store.has('fixed:home'));
  assert.equal(puts.at(-1).opts, undefined, 'fixed subscription must not have a TTL');
}

// 5. Reading requires the access token.
assert.equal((await call(env, 'GET', '/sub/fixed/home')).status, 403);

// 6. Raw output keeps xhttp params and swaps in the preferred IPs.
{
  const lines = await decodeRaw(await call(env, 'GET', '/sub/fixed/home?token=s3cret'));
  assert.equal(lines.length, 2);
  const u = new URL(lines[0]);
  assert.equal(u.hostname, '104.16.1.2');
  assert.equal(u.port, '8443');
  assert.equal(u.searchParams.get('type'), 'xhttp');
  assert.equal(u.searchParams.get('mode'), 'auto');
  assert.equal(u.searchParams.get('encryption'), 'none');
  assert.equal(u.searchParams.get('sni'), 'edge.example.com');
  assert.equal(u.searchParams.get('host'), 'edge.example.com');
  assert.equal(u.searchParams.get('path'), '/abc');
}

// 7. Updating only preferredIps keeps the stored nodeLinks.
{
  const res = await call(env, 'POST', '/api/fixed/home', {
    auth: 'Bearer s3cret',
    body: { preferredIps: '172.66.0.9#NEW' },
  });
  assert.equal(res.status, 200);
  const lines = await decodeRaw(await call(env, 'GET', '/sub/fixed/home?token=s3cret'));
  assert.equal(lines.length, 1);
  assert.equal(new URL(lines[0]).hostname, '172.66.0.9');
}

// 8. Old short-link route still works and unknown fixed names 404.
assert.equal((await call(env, 'GET', '/sub/fixed/missing?token=s3cret')).status, 404);
assert.equal((await call(env, 'GET', '/sub/doesnotexist?token=s3cret')).status, 404);

// 9. Clash output works for the fixed subscription.
{
  const res = await call(env, 'GET', '/sub/fixed/home?token=s3cret&target=clash');
  assert.equal(res.status, 200);
  assert.match(await res.text(), /proxies:/);
}

console.log('fixed subscription test passed');
