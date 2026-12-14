import { installSas } from './sas.js';
import { MatrixClient, ClientEvent, Filter, MemoryStore, SyncState } from 'matrix-js-sdk';
import { server, megolm, message, deviceStore, inspectSession, transport, verifyKeys, filterSpec, UserError } from './protocol.js';

const noop = () => {};
const logger = { trace: noop, debug: noop, info: noop, warn: noop, error: noop, log: noop, getChild: () => logger };

async function sync(client, session, signal) {
    const filter = new Filter(session.userId);
    filter.setDefinition(filterSpec(session.roomId));
    await new Promise((resolve, reject) => {
        const onAbort = () => finish(signal.reason);
        const onSync = state => {
            if (state === SyncState.Prepared || state === SyncState.Syncing) finish();
            if (state === SyncState.Error || state === SyncState.Stopped) finish(new UserError('Не удалось синхронизировать комнату.'));
        };
        function finish(error) {
            client.off(ClientEvent.Sync, onSync);
            signal.removeEventListener('abort', onAbort);
            if (error) reject(error); else resolve();
        }
        signal.throwIfAborted();
        signal.addEventListener('abort', onAbort, { once: true });
        client.on(ClientEvent.Sync, onSync);
        client.startClient({ filter, initialSyncLimit: 1, disablePresence: true, lazyLoadMembers: false }).catch(finish);
    });
}

function readyRoom(client, roomId) {
    const room = client.getRoom(roomId);
    return room?.getMyMembership() === 'join' &&
        room.currentState.getStateEvents('m.room.encryption', '')?.getContent()?.algorithm === megolm;
}

// Hold a single SDK client and exclusive crypto-store lock for the whole widget session.
// This also receives requests from Element while the user isn't sending a test message.
export async function openCrypto(session, token, invalidate, signal, notify) {
    if (!navigator.locks || !globalThis.indexedDB || !crypto.subtle) {
        throw new UserError('Для шифрования нужны IndexedDB и Web Locks. Обновите Android System WebView.');
    }
    const prefix = deviceStore(session);
    const { userId, deviceId, roomId } = session;
    const controller = new AbortController();
    const abort = AbortSignal.any([signal, controller.signal]);
    const state = { roomId, userId, deviceId, verified: false, attempted: false };
    const close = () => controller.abort();
    return new Promise((resolve, reject) => {
        navigator.locks.request(prefix, { ifAvailable: true }, async lock => {
            if (!lock) throw new UserError('Эта сессия уже используется в другом окне.');
            abort.throwIfAborted();
            const client = new MatrixClient({
                baseUrl: server, userId, deviceId, accessToken: token, useAuthorizationHeader: true,
                fetchFn: transport(state, invalidate, abort), disableVoip: true, store: new MemoryStore(), logger,
                verificationMethods: ['m.sas.v1'],
            });
            let sas;
            try {
                const material = new TextEncoder().encode(prefix + '\0' + token);
                const storageKey = new Uint8Array(await crypto.subtle.digest('SHA-256', material));
                await client.initRustCrypto({ useIndexedDB: true, cryptoDatabasePrefix: prefix, storageKey });
                abort.throwIfAborted();
                const backend = client.getCrypto();
                const local = await backend.getOwnDeviceKeys();
                verifyKeys(session.published, local, deviceId);
                abort.throwIfAborted();
                localStorage.setItem(prefix, JSON.stringify(local));
                state.verified = true;
                sas = installSas(client);
                notify('Синхронизация ключей…');
                await sync(client, session, abort);
                async function ensureRoom() {
                    if (!readyRoom(client, roomId) || !(await backend.isEncryptionEnabledInRoom(roomId))) {
                        throw new UserError('Ключи комнаты не готовы. Сообщение не отправлено.');
                    }
                    abort.throwIfAborted();
                }
                await ensureRoom();

                async function send(job) {
                    const request = AbortSignal.any([abort, job]);
                    state.attempted = false;
                    try {
                        const checked = await inspectSession(token, session, invalidate, request);
                        verifyKeys(checked.published, local, deviceId);
                        await ensureRoom();
                        request.throwIfAborted();
                        notify('Шифрование и отправка…');
                        state.transaction = crypto.randomUUID();
                        const expired = () => { state.transaction = null; };
                        request.addEventListener('abort', expired, { once: true });
                        try {
                            const result = await client.sendEvent(roomId, 'm.room.message',
                                { msgtype: 'm.text', body: message }, state.transaction);
                            if (!state.attempted || !result.event_id) throw new UserError('Сервер не подтвердил отправку.');
                            return result.event_id;
                        } finally {
                            state.transaction = null;
                            request.removeEventListener('abort', expired);
                        }
                    } catch (error) {
                        if (state.attempted) throw new UserError('Нет подтверждения от сервера. Перед повтором проверьте чат.');
                        if (error instanceof UserError || request.aborted) throw error;
                        throw new UserError('Не удалось зашифровать сообщение.');
                    }
                }
                const stopped = new Promise(done => abort.addEventListener('abort', done, { once: true }));
                abort.throwIfAborted();
                resolve({ send, verify: sas.open, close });
                await stopped;
            } catch (error) {
                if (error instanceof UserError || abort.aborted) throw error;
                throw new UserError('Не удалось подготовить ключи. Проверьте тестовую сессию и доступ к IndexedDB.');
            } finally {
                sas?.dispose();
                close();
                client.stopClient();
            }
        }).catch(reject);
    });
}
