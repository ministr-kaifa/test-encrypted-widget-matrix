export const server = 'https://zverevo.bazagon.link';
export const megolm = 'm.megolm.v1.aes-sha2';
export const message = 'Проверка сквозного шифрования Matrix 🔐';
export const tokenPrefix = 'matrix-encryption-test:v1:token:';
export const roomPattern = /^![^/?#\s\\\x00-\x1f]{1,254}$/u;
export const userPattern = /^@[^:/?#\s\\]+:[^/?#\s\\]+$/u;

export class UserError extends Error {}

export function parseContext(href) {
    const url = new URL(href);
    const params = new URLSearchParams(url.hash.replace(/^#\/?\??/, ''));
    for (const [k, v] of url.searchParams) params.append(k, v);
    for (const base of params.getAll('matrix_base_url')) {
        if (base.replace(/\/+$/, '') !== server) throw new UserError('Неизвестный сервер Matrix.');
    }
    const roomId = params.get('roomId') || '';
    const userId = params.get('userId') || '';
    if (roomId && !roomPattern.test(roomId)) throw new UserError('Неверный ID комнаты.');
    if (userId && !userPattern.test(userId)) throw new UserError('Неверный ID пользователя.');
    return { roomId, userId };
}

export function tokenKey({ userId, roomId }) {
    return tokenPrefix + JSON.stringify([server, userId || roomId]);
}

export function deviceStore({ userId, deviceId }) {
    return 'matrix-encryption-test:v1:device:' + JSON.stringify([server, userId, deviceId]);
}

export function verifyKeys(published, local, deviceId) {
    if (!published) return;
    if (!local?.ed25519 || !local?.curve25519 ||
        published.keys?.['ed25519:' + deviceId] !== local.ed25519 ||
        published.keys?.['curve25519:' + deviceId] !== local.curve25519) {
        throw new UserError('Ключи устройства не совпадают. Выйдите и войдите заново.');
    }
}

export function filterSpec(roomId) {
    const states = ['m.room.member', 'm.room.encryption', 'm.room.history_visibility', 'm.room.create', 'm.room.power_levels'];
    return {
        presence: { types: [] }, account_data: { types: [] },
        room: {
            rooms: [roomId], include_leave: false,
            state: { types: states }, timeline: { types: states, limit: 1 },
            account_data: { types: [] }, ephemeral: { types: [] },
        },
    };
}

function requireSafe(ok) {
    if (!ok) throw new UserError('Небезопасный запрос заблокирован. Открытый текст не отправлен.');
}

// Check the final wire request rather than relying solely on the SDK's room state.
export function checkRequest(url, method, payload, state) {
    requireSafe(url.origin === server && !url.username && !url.password && !url.searchParams.has('access_token'));
    const path = url.pathname.split('/').slice(1).map(decodeURIComponent);
    const [root, api, v, group, id, action, type, tx] = path;
    requireSafe(root === '_matrix' && api === 'client');
    if (method === 'GET') {
        if (group === 'rooms') requireSafe(id === state.roomId);
        if (group === 'sync') {
            url.searchParams.set('filter', JSON.stringify(filterSpec(state.roomId)));
            url.searchParams.set('set_presence', 'offline');
        }
        return;
    }
    requireSafe(v === 'v3');
    if (method === 'POST' && group === 'keys' && path.length === 5) {
        requireSafe(id === 'query' || (state.verified && (id === 'upload' || id === 'claim')));
        return;
    }
    requireSafe(state.verified);
    if (method === 'POST' && group === 'user' && path.length === 6 && id === state.userId && action === 'filter') {
        requireSafe(payload.room?.rooms?.length === 1 && payload.room.rooms[0] === state.roomId);
        return;
    }
    // SAS control messages are Matrix to-device events, never room messages.
    // Only self-verification may update device and identity signatures.
    if (method === 'POST' && group === 'keys' && id === 'signatures' && action === 'upload' && path.length === 6) {
        requireSafe(Object.keys(payload).length === 1 && Object.hasOwn(payload, state.userId));
        const values = Object.values(payload[state.userId]);
        requireSafe(values.length && values.every(value => value?.user_id === state.userId &&
            value?.signatures?.[state.userId] && value.keys && !('body' in value)));
        return;
    }
    if (method === 'PUT' && group === 'sendToDevice' && path.length === 6 && action &&
        /^m\.key\.verification\.(request|ready|start|accept|key|mac|done|cancel)$/.test(id)) {
        const messages = payload?.messages || {};
        requireSafe(Object.keys(messages).length === 1 && Object.hasOwn(messages, state.userId));
        const events = Object.values(messages[state.userId]);
        requireSafe(events.length && events.every(event => event && typeof event === 'object' &&
            !('body' in event) && !('secret' in event) && !('msgtype' in event) &&
            typeof event.transaction_id === 'string' && event.transaction_id &&
            (!event.from_device || event.from_device === state.deviceId)));
        return;
    }
    if (method === 'PUT' && group === 'sendToDevice' && id === 'm.room.encrypted' && path.length === 6) {
        const envelopes = Object.values(payload.messages).flatMap(map => Object.values(map));
        requireSafe(envelopes.length && envelopes.every(e =>
            e.algorithm === 'm.olm.v1.curve25519-aes-sha2' && e.ciphertext && !('body' in e)));
        return;
    }
    requireSafe(method === 'PUT' && path.length === 8 && group === 'rooms' && id === state.roomId &&
        action === 'send' && type === 'm.room.encrypted' && tx && tx === state.transaction);
    requireSafe(payload.algorithm === megolm && typeof payload.ciphertext === 'string' &&
        payload.ciphertext.length > 32 && typeof payload.session_id === 'string' && payload.session_id &&
        Object.keys(payload).every(k => ['algorithm', 'sender_key', 'device_id', 'session_id', 'ciphertext'].includes(k)));
    state.transaction = null;
    state.attempted = true;
}

export function transport(state, onInvalid, signal) {
    return async (input, init = {}) => {
        const url = new URL(input);
        const method = (init.method || 'GET').toUpperCase();
        // The SDK asks trusted devices for account-wide cross-signing and recovery keys
        // after SAS. A room widget doesn't need those secrets. Reject locally, not as a
        // retryable network error; the signed device can still send encrypted events.
        if (url.origin === server && method === 'PUT' &&
            url.pathname.startsWith('/_matrix/client/v3/sendToDevice/m.secret.request/')) {
            return Response.json({ errcode: 'M_FORBIDDEN', error: 'Account secrets are not used by this widget.' }, { status: 403 });
        }
        checkRequest(url, method, init.body ? JSON.parse(init.body) : null, state);
        const response = await fetch(url, {
            ...init, credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer',
            signal: init.signal ? AbortSignal.any([signal, init.signal]) : signal,
        });
        if (response.status === 401) onInvalid();
        return response;
    };
}

export async function inspectSession(token, context, onInvalid, signal) {
    const request = transport(context, onInvalid, signal);
    const api = async (path, data) => {
        const response = await request(server + '/_matrix/client/v3/' + path, {
            method: data ? 'POST' : 'GET',
            headers: { Authorization: 'Bearer ' + token, ...(data && { 'Content-Type': 'application/json' }) },
            body: data ? JSON.stringify(data) : undefined,
        });
        if (response.status === 401) throw new UserError('Сессия истекла. Войдите снова.');
        if (response.status === 403) throw new UserError('Нет доступа к комнате.');
        if (response.status === 404 && path.endsWith('m.room.encryption')) throw new UserError('В комнате не включено сквозное шифрование.');
        if (response.status === 429) throw new UserError('Слишком много запросов. Повторите позже.');
        if (!response.ok) throw new UserError('Ошибка Matrix: HTTP ' + response.status);
        return response.json();
    };
    const { user_id: userId, device_id: deviceId } = await api('account/whoami');
    if (!userPattern.test(userId) || !deviceId || typeof deviceId !== 'string') {
        throw new UserError('Сервер не подтвердил устройство Matrix.');
    }
    if (context.userId && context.userId !== userId) throw new UserError('Вход выполнен под другим аккаунтом Matrix.');
    if (context.deviceId && context.deviceId !== deviceId) throw new UserError('Не совпадает устройство Matrix.');
    const { roomId } = context;
    const path = 'rooms/' + encodeURIComponent(roomId) + '/state/';
    const member = await api(path + 'm.room.member/' + encodeURIComponent(userId));
    if (member.membership !== 'join') throw new UserError('Сначала вступите в комнату.');
    const encryption = await api(path + 'm.room.encryption');
    if (encryption.algorithm !== megolm) throw new UserError('Эта комната не использует Megolm.');
    const query = await api('keys/query', { device_keys: { [userId]: [deviceId] } });
    if (!query.device_keys || Object.keys(query.failures || {}).length) throw new UserError('Не удалось проверить ключи устройства.');
    const published = query.device_keys[userId]?.[deviceId];
    if (published) requireSafe(published.user_id === userId && published.device_id === deviceId);
    return { roomId, userId, deviceId, published };
}
