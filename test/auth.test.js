import { test } from 'node:test';
import assert from 'node:assert/strict';
import { login, isWidgetSession, revokeSession } from '../src/auth.js';
import { server, UserError, inspectSession } from '../src/protocol.js';

const userId = '@alice:example.org';
const signature = /^E2EETEST_[a-f0-9]{32}$/;
const endpoint = server + '/_matrix/client/v3/';
const secret = ' dummy input with spaces ';
const signal = new AbortController().signal;
const offer = () => Response.json({ flows: [{ type: 'm.login.password' }] });

test('sign-in talks only to Matrix, preserving password spaces; no device reuse or password persistence', async t => {
    const devices = new Set();
    t.mock.method(globalThis, 'fetch', async (url, opts) => {
        assert.equal(url, endpoint + 'login');
        assert.equal(opts.redirect, 'error');
        assert.equal(opts.credentials, 'omit');
        assert.equal(opts.cache, 'no-store');
        assert.equal(opts.headers?.Authorization, undefined);
        if (!opts.method) return offer();
        assert.equal(opts.method, 'POST');
        const body = JSON.parse(opts.body);
        assert.equal(body.type, 'm.login.password');
        assert.deepEqual(body.identifier, {type:'m.id.user', user:userId});
        assert.equal(body.password, secret);
        assert.match(body.device_id, signature);
        assert(!devices.has(body.device_id));
        devices.add(body.device_id);
        return Response.json({ access_token:'dummy', device_id: body.device_id, user_id:userId,
            well_known:{'m.homeserver':{base_url:'https://invalid.example'}} });
    });
    for (let i=0; i<2; ++i) {
        const session = await login(userId, secret, userId, signal);
        assert(isWidgetSession(session));
        assert.deepEqual(Object.keys(session).sort(), ['accessToken', 'deviceId', 'userId']);
        assert(!JSON.stringify(session).includes(secret));
    }
    assert.equal(devices.size, 2);
});

test('refuses another MXID before network access; no password sent without advertised flow', async t => {
    const mock = t.mock.method(globalThis, 'fetch', async (url, opts) => {
        assert.equal(opts.body, undefined);
        return Response.json({ flows:[{type:'m.login.sso'}] });
    });
    await assert.rejects(login('@other:example.org', secret, userId, signal), UserError);
    assert.equal(mock.mock.callCount(), 0);
    await assert.rejects(login(userId, secret, userId, signal), /Пароль не отправлен/);
    assert.equal(mock.mock.callCount(), 1);
});

test('unexpected device or identity from Matrix never authorizes room access', async t => {
    const mock = t.mock.method(globalThis, 'fetch', async (url, opts) => {
        if (url === endpoint+'login') {
            if (!opts.method) return offer();
            return Response.json({ access_token:'dummy', device_id:'ELEMENT', user_id:userId });
        }
        assert.equal(String(url), endpoint+'account/whoami');
        return Response.json({user_id:userId, device_id:'ELEMENT'});
    });
    await assert.rejects(login(userId, secret, userId, signal), UserError);
    await assert.rejects(inspectSession('dummy', {userId,deviceId:'NEW',roomId:'!room'}, () => {}, signal), UserError);
    assert.equal(mock.mock.callCount(),3);
});

test('logs out just the widget device after a fresh whoami, never an Element session or all devices', async t => {
    const value = {userId, deviceId:'E2EETEST_'+'a'.repeat(32), accessToken:'dummy'};
    let whoami = 'ELEMENT';
    const calls = [];
    t.mock.method(globalThis, 'fetch', async (url, opts) => {
        calls.push(url);
        assert.equal(opts.headers.Authorization, 'Bearer dummy');
        assert.equal(opts.redirect, 'error');
        if (url === endpoint+'account/whoami') return Response.json({user_id:userId, device_id:whoami});
        assert.equal(url, endpoint+'logout');
        assert.equal(opts.method,'POST');
        assert.equal(opts.body,'{}');
        return Response.json({});
    });
    assert.equal(await revokeSession({...value,deviceId:'ELEMENT'}),false);
    assert.equal(calls.length, 0);
    assert.equal(await revokeSession(value),false);
    assert.deepEqual(calls, [endpoint+'account/whoami']);
    whoami = value.deviceId;
    assert.equal(await revokeSession(value),true);
    assert.deepEqual(calls, [endpoint+'account/whoami',endpoint+'account/whoami',endpoint+'logout']);
});
