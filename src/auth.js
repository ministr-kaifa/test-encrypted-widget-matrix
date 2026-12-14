import { server, userPattern, UserError } from './protocol.js';

const endpoint = server + '/_matrix/client/v3/';
const options = Object.freeze({ credentials:'omit', cache:'no-store', redirect:'error', referrerPolicy:'no-referrer' });
const devicePattern = /^E2EETEST_[a-f0-9]{32}$/;
const deviceLabel = 'Тест шифрования · Matrix Widget';

export function isWidgetSession(value) {
    return typeof value?.accessToken === 'string' && /^[\x21-\x7e]+$/.test(value.accessToken) &&
        userPattern.test(value.userId) && devicePattern.test(value.deviceId);
}

// Only the session this widget created may be revoked. Confirm the live identity again:
// localStorage is origin-wide, so its contents alone cannot prove device ownership.
export async function revokeSession(value, signal = AbortSignal.timeout(10000)) {
    if (!isWidgetSession(value)) return false;
    const headers = { Authorization: 'Bearer ' + value.accessToken };
    try {
        const response = await fetch(endpoint + 'account/whoami', { ...options, signal, headers });
        if (response.status === 401) return true;
        if (!response.ok) return false;
        const identity = await response.json();
        if (identity.user_id !== value.userId || identity.device_id !== value.deviceId) return false;
        const revoked = await fetch(endpoint + 'logout', {
            ...options, signal, method: 'POST', headers: { ...headers, 'Content-Type': 'application/json' }, body: '{}',
        });
        return revoked.ok || revoked.status === 401;
    } catch { return false; }
}

export async function login(username, password, expectedUser, signal) {
    const identifier = username.trim();
    if (!identifier || /\s/.test(identifier) || !password ||
        (expectedUser && identifier !== expectedUser)) {
        throw new UserError('Проверьте имя пользователя и пароль.');
    }
    const method = await fetch(endpoint + 'login', { ...options, signal });
    if (method.status === 403) throw new UserError('Сервер Matrix не разрешает вход из этой сети.');
    if (method.status === 429) throw new UserError('Слишком много попыток. Попробуйте позже.');
    if (!method.ok) throw new UserError('Не удалось проверить доступные способы входа.');
    const { flows } = await method.json();
    if (!Array.isArray(flows) || !flows.some(flow => flow.type === 'm.login.password')) {
        throw new UserError('Сервер не поддерживает вход по паролю. Пароль не отправлен.');
    }

    // A new random device for every sign-in, never Element's ID or a URL-supplied ID.
    const deviceId = 'E2EETEST_' + crypto.randomUUID().replaceAll('-', '');
    const response = await fetch(endpoint + 'login', {
        ...options, signal, method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            type: 'm.login.password', identifier: { type: 'm.id.user', user: identifier }, password,
            device_id: deviceId, initial_device_display_name: deviceLabel,
        }),
    });
    if (response.status === 429) throw new UserError('Слишком много попыток. Попробуйте позже.');
    if (response.status === 403 || response.status === 401) throw new UserError('Не удалось войти. Проверьте имя и пароль.');
    if (!response.ok) throw new UserError('Ошибка входа Matrix: HTTP ' + response.status);
    const data = await response.json();
    const result = { userId: data.user_id, deviceId: data.device_id, accessToken: data.access_token };
    if (!isWidgetSession(result) || result.deviceId !== deviceId) {
        throw new UserError('Сервер не подтвердил новую сессию виджета.');
    }
    if ((expectedUser && result.userId !== expectedUser) ||
        (identifier.startsWith('@') && identifier !== result.userId)) {
        await revokeSession(result);
        throw new UserError('Вход выполнен под другим аккаунтом Matrix.');
    }
    return result;
}
