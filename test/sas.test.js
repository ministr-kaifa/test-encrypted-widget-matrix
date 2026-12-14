import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkRequest, transport, UserError, server } from '../src/protocol.js';

const userId = '@alice:example.org';
const other = '@bob:example.org';
const deviceId = 'WIDGET';
const state = { userId, deviceId, roomId: '!test:example.org', verified: true };
const api = path => new URL(server + '/_matrix/client/v3/' + path);
const toDevice = method => api('sendToDevice/m.key.verification.' + method + '/tx');
const envelope = (to, fields = {}) => ({ messages: {
    [to]: { ELEMENT: { transaction_id: 'sas-test', from_device: deviceId, ...fields } },
} });

test('only SAS control events to the same account are allowed; never a room message', () => {
    for (const stage of ['request', 'ready', 'start', 'accept', 'key', 'mac', 'done', 'cancel']) {
        const url = toDevice(stage);
        checkRequest(url, 'PUT', envelope(userId), state);
        for (const invalid of [
            envelope(other), envelope(userId, { from_device: 'WRONG' }), envelope(userId, { body: 'not SAS' }),
            envelope(userId, { transaction_id: '' }), envelope(userId, { secret: 'not SAS' }),
            { messages: { ...envelope(userId).messages, ...envelope(other).messages } },
        ]) assert.throws(() => checkRequest(url, 'PUT', invalid, state), UserError);
        assert.throws(() => checkRequest(url, 'PUT', envelope(userId), { ...state, verified: false }), UserError);
    }
    for (const invalid of [toDevice('other'), api('sendToDevice/m.secret.send/tx'),
        api('rooms/!test:example.org/send/m.key.verification.request/tx')]) {
        assert.throws(() => checkRequest(invalid, 'PUT', envelope(userId), state), UserError);
    }
});

test('a verification signature cannot modify a different user, keys or sessions', () => {
    const url = api('keys/signatures/upload');
    const device = { user_id: userId, keys: { 'ed25519:ELEMENT': 'public' }, signatures: { [userId]: { 'ed25519:WIDGET': 'sig' } } };
    checkRequest(url, 'POST', { [userId]: { ELEMENT: device } }, state);
    for (const value of [
        { [other]: { ELEMENT: device } },
        { [userId]: { ELEMENT: { ...device, user_id: other } } },
        { [userId]: { ELEMENT: device }, [other]: {} },
        { [userId]: { ELEMENT: { ...device, body: 'unexpected' } } },
    ]) assert.throws(() => checkRequest(url, 'POST', value, state), UserError);
    assert.throws(() => checkRequest(api('keys/device_signing/upload'), 'POST', {}, state), UserError);
});

test('verification cannot ask a trusted device for private account or backup keys', async t => {
    t.mock.method(globalThis, 'fetch', () => assert.fail('Secret request reached the network'));
    const request = transport(state, () => assert.fail('Session invalidated'), new AbortController().signal);
    const url = api('sendToDevice/m.secret.request/tx');
    for (const name of ['m.cross_signing.master', 'm.cross_signing.self_signing', 'm.cross_signing.user_signing', 'm.megolm_backup.v1']) {
        const packet = { messages: { [userId]: { ELEMENT: { name, action: 'request', requesting_device_id: deviceId, request_id: 'test' } } } };
        const blocked = await request(url, { method: 'PUT', body: JSON.stringify(packet) });
        assert.equal(blocked.status, 403);
        assert.equal((await blocked.json()).errcode, 'M_FORBIDDEN');
    }
});
