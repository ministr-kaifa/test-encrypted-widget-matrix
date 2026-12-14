import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
    parseContext, roomPattern, checkRequest, inspectSession, tokenKey, verifyKeys,
    deviceStore, UserError, megolm, server,
} from '../src/protocol.js';

const userId = '@alice:example.org', roomId = '!room:example.org', deviceId = 'DEDICATED';
const scope = { roomId, userId };
const state = () => ({ ...scope, verified: true, transaction: 'txn' });
const api = path => new URL(server + '/_matrix/client/v3/' + path);
const wire = { algorithm: megolm, ciphertext: 'C'.repeat(100), session_id: 'session' };
const send = 'rooms/' + encodeURIComponent(roomId) + '/send/m.room.encrypted/txn';

test('Element room ID formats, strict server, URL tokens never consumed', () => {
    const url = 'https://widget.invalid/#/?roomId=' + roomId + '&userId=' + userId;
    assert.deepEqual(parseContext(url + '&access_token=fake'), scope);
    assert.deepEqual(parseContext('https://widget.invalid/#/?roomId=!opaque'), {roomId:'!opaque', userId:''});
    assert(!roomPattern.test('!x/other'));
    assert.throws(() => parseContext(url + '&matrix_base_url=https://attacker.invalid'), UserError);
    assert.throws(() => parseContext(url + '&matrix_base_url=' + server + '&matrix_base_url=https://attacker.invalid'), UserError);
});

test('scoped session and crypto stores', () => {
    assert.notEqual(tokenKey(scope), tokenKey({ ...scope, userId:'@bob:example.org' }));
    assert.notEqual(tokenKey({roomId}), tokenKey({roomId:'!opaque'}));
    assert.notEqual(deviceStore({userId,deviceId}), deviceStore({userId,deviceId:'OTHER'}));
});

test('refuses active devices and lost or inconsistent crypto stores', () => {
    const published = { keys: { 'curve25519:DEDICATED':'curve', 'ed25519:DEDICATED':'ed' } };
    verifyKeys(published, {curve25519:'curve',ed25519:'ed'}, deviceId);
    for (const local of [null, {}, {curve25519:'curve',ed25519:'wrong'}]) {
        assert.throws(() => verifyKeys(published, local, deviceId), UserError);
    }
});

test('one encrypted transaction, selected room only; no extra plaintext fields', () => {
    const active = state();
    for (const bad of [send.replace('m.room.encrypted','m.room.message'), send.replace('txn','other'),
        send.replace(encodeURIComponent(roomId),'!else'), 'rooms/!room/state/m.room.encryption']) {
        assert.throws(() => checkRequest(api(bad), 'PUT', wire, active), UserError);
    }
    for (const bad of [{body:'no'}, {...wire,body:'no'}, {...wire,ciphertext:''}, {...wire,algorithm:'fake'}]) {
        assert.throws(() => checkRequest(api(send), 'PUT', bad, active), UserError);
    }
    checkRequest(api(send), 'PUT', wire, active);
    assert.equal(active.attempted, true);
    assert.throws(() => checkRequest(api(send), 'PUT', wire, active), UserError);
});

test('all writes gated on key check; no off-server requests or token URLs', () => {
    const unverified = {...state(),verified:false};
    for (const path of ['keys/upload','keys/claim']) {
        assert.throws(() => checkRequest(api(path), 'POST', {}, unverified), UserError);
    }
    assert.throws(() => checkRequest(api(send), 'PUT', wire, unverified), UserError);
    assert.throws(() => checkRequest(api('sync?access_token=bad'), 'GET', null, state()), UserError);
    assert.throws(() => checkRequest(new URL('https://attacker.invalid/_matrix/client/v3/sync'), 'GET', null, state()), UserError);
    const sync = api('sync');
    checkRequest(sync, 'GET', null, state());
    assert.deepEqual(JSON.parse(sync.searchParams.get('filter')).room.rooms, [roomId]);
    assert.equal(sync.searchParams.get('set_presence'), 'offline');
});

test('401 invalidates; wrong user, no membership, unencrypted rooms refused before keys', async t => {
    let invalid = 0, mode = '401';
    t.mock.method(globalThis, 'fetch', async (url, opts) => {
        assert.equal(url.origin, server);
        assert.equal(opts.headers.Authorization, 'Bearer dummy');
        assert.equal(opts.redirect, 'error');
        assert.equal(opts.credentials, 'omit');
        if (mode === '401') return Response.json({}, {status:401});
        if (url.pathname.endsWith('/whoami')) return Response.json({user_id:mode === 'user' ? '@other:example.org' : userId, device_id:deviceId});
        if (url.pathname.includes('m.room.member')) return Response.json({membership:mode === 'left' ? 'leave' : 'join'});
        if (url.pathname.includes('m.room.encryption')) return Response.json({}, {status:404});
        assert.fail('Unexpected Matrix request');
    });
    for (mode of ['401','user','left','plain']) {
        await assert.rejects(inspectSession('dummy', scope, () => {invalid++}, new AbortController().signal), UserError);
    }
    assert.equal(invalid, 1);
});
