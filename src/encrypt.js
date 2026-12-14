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

export async function encryptAndSend(session, token, invalidate, signal, notify) {
    if (!navigator.locks || !globalThis.indexedDB || !crypto.subtle) {
        throw new UserError('Для шифрования нужны IndexedDB и Web Locks. Обновите Android System WebView.');
    }
    const prefix = deviceStore(session);
    return navigator.locks.request(prefix, { ifAvailable: true }, async lock => {
        if (!lock) throw new UserError('Эта сессия уже используется в другом окне.');
        const controller = new AbortController();
        const abort = AbortSignal.any([signal, controller.signal]);
        const { userId, deviceId, roomId } = session;
        const checked = await inspectSession(token, session, invalidate, abort);
        if (checked.deviceId !== deviceId) throw new UserError('Изменилось устройство Matrix.');
        const state = { roomId, userId, verified: false, attempted: false };
        const client = new MatrixClient({
            baseUrl: server, userId, deviceId, accessToken: token, useAuthorizationHeader: true,
            fetchFn: transport(state, invalidate, abort), disableVoip: true, store: new MemoryStore(), logger,
        });
        try {
            // Derive a store key from the dedicated random session token, never a URL parameter.
            const material = new TextEncoder().encode(prefix + '\0' + token);
            const storageKey = new Uint8Array(await crypto.subtle.digest('SHA-256', material));
            await client.initRustCrypto({ useIndexedDB: true, cryptoDatabasePrefix: prefix, storageKey });
            abort.throwIfAborted();
            const backend = client.getCrypto();
            const local = await backend.getOwnDeviceKeys();
            verifyKeys(checked.published, local, deviceId);
            localStorage.setItem(prefix, JSON.stringify(local));
            state.verified = true;
            notify('Синхронизация ключей…');
            await sync(client, checked, abort);
            const room = client.getRoom(roomId);
            const encryption = room?.currentState.getStateEvents('m.room.encryption', '');
            if (room?.getMyMembership() !== 'join' || encryption?.getContent()?.algorithm !== megolm ||
                !(await backend.isEncryptionEnabledInRoom(roomId))) {
                throw new UserError('Ключи комнаты не готовы. Сообщение не отправлено.');
            }
            abort.throwIfAborted();
            notify('Шифрование и отправка…');
            state.transaction = crypto.randomUUID();
            const result = await client.sendEvent(roomId, 'm.room.message', { msgtype: 'm.text', body: message }, state.transaction);
            if (!state.attempted || !result.event_id) throw new UserError('Сервер не подтвердил отправку.');
            return result.event_id;
        } catch (error) {
            if (state.attempted) throw new UserError('Нет подтверждения от сервера. Перед повтором проверьте чат.');
            if (error instanceof UserError || abort.aborted) throw error;
            throw new UserError('Не удалось подготовить ключи. Проверьте тестовую сессию и доступ к IndexedDB.');
        } finally {
            controller.abort();
            client.stopClient();
        }
    });
}
