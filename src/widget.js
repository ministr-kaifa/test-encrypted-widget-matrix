import { parseContext, roomPattern, tokenKey, deviceStore, inspectSession, verifyKeys, UserError, message } from './protocol.js';
import { login, isWidgetSession, revokeSession } from './auth.js';

const $ = id => document.getElementById(id);
const form = $('connect');
const room = $('room');
const username = $('username');
const password = $('password');
const send = $('send');
const verify = $('verify');
const retry = $('retry');
const logout = $('logout');
const status = $('status');
const identity = $('identity');
const connected = $('connected');
const event = $('event');
$('preview').textContent = message;
let context, session, credentials, key, job;

function notify(text, state = '') {
    status.dataset.state = state;
    status.textContent = text;
}

function refresh() {
    form.hidden = Boolean(credentials);
    connected.hidden = !session;
    identity.hidden = !(credentials || context?.roomId);
    identity.textContent = credentials ? [credentials.userId, context.roomId].join('\n') : context?.roomId || '';
    logout.hidden = !credentials;
    retry.hidden = !(credentials && !session && !job);
    for (const el of [send, verify, room, username, password, logout, $('submit')]) el.disabled = !!job;
}

function storedSession(scope) {
    const raw = localStorage.getItem(tokenKey(scope));
    if (!raw) return null;
    let value;
    try { value = JSON.parse(raw); } catch { /* Older versions stored a manually supplied token. */ }
    if (isWidgetSession(value) && (!scope.userId || scope.userId === value.userId)) return value;
    // Never use or remotely sign out an unrelated or legacy Element session.
    localStorage.removeItem(tokenKey(scope));
    return null;
}

function clearLocal() {
    session?.close();
    try {
        if (credentials && storedSession(context)?.accessToken === credentials.accessToken) {
            localStorage.removeItem(key);
        }
    } catch { notify('Хранилище недоступно. Удалите данные сайта в браузере.', 'error'); }
    credentials = session = null;
    password.value = '';
    event.hidden = true;
    event.textContent = '';
    refresh();
}

function invalid() {
    job?.abort(new UserError('Сессия истекла. Войдите снова.'));
    clearLocal();
    notify('Сессия истекла. Войдите снова.', 'error');
}

async function run(action) {
    if (job) return;
    const controller = new AbortController();
    job = controller;
    const timer = setTimeout(() => controller.abort(new UserError('Время ожидания истекло. Проверьте соединение и чат.')), 60000);
    event.hidden = true;
    refresh();
    try {
        await action(controller.signal);
    } catch (error) {
        const cause = controller.signal.aborted ? controller.signal.reason : error;
        if (cause?.name === 'AbortError') return;
        notify(cause instanceof UserError ? cause.message : 'Не удалось подключиться к Matrix. Проверьте сеть и доступ к хранилищу.', 'error');
    } finally {
        clearTimeout(timer);
        job = null;
        refresh();
    }
}

async function connect(value, scope, signal) {
    notify('Проверка сессии…');
    const expected = { roomId: scope.roomId, userId: scope.userId || value.userId, deviceId: value.deviceId };
    const checked = await inspectSession(value.accessToken, expected, invalid, signal);
    signal.throwIfAborted();
    verifyKeys(checked.published, JSON.parse(localStorage.getItem(deviceStore(checked)) || 'null'), checked.deviceId);
    if (!context.roomId) {
        const params = new URLSearchParams({ roomId: scope.roomId });
        if (scope.userId) params.set('userId', scope.userId);
        history.replaceState(null, '', '#/?' + params);
    }
    key = tokenKey(scope);
    localStorage.setItem(key, JSON.stringify(value));
    context = scope;
    $('room-block').hidden = true;
    credentials = value;
    password.value = '';
    notify('Подготовка шифрования…');
    const { openCrypto } = await import('./encrypt.js');
    signal.throwIfAborted();
    session = await openCrypto(checked, value.accessToken, invalid, signal, notify);
    notify('');
}

form.addEventListener('submit', e => {
    e.preventDefault();
    if (!context || credentials || job) return;
    const scope = { ...context, roomId: context.roomId || room.value.trim() };
    if (!roomPattern.test(scope.roomId)) return notify('Укажите ID комнаты, начинающийся с !', 'error');
    if (!navigator.locks || !globalThis.indexedDB || !crypto.subtle) {
        return notify('Для шифрования нужны IndexedDB и Web Locks. Обновите Android System WebView.', 'error');
    }
    const name = username.value.trim();
    const secret = password.value;
    password.value = '';
    run(signal => navigator.locks.request(tokenKey(scope), { ifAvailable: true }, async lock => {
        if (!lock) throw new UserError('Вход уже выполняется в другом окне.');
        const saved = storedSession(scope);
        if (saved && !scope.userId && saved.userId !== name && saved.userId.slice(1).split(':')[0] !== name) {
            throw new UserError('В этой комнате уже есть другая сессия. Откройте её и выйдите из виджета.');
        }
        notify('Вход в Matrix…');
        const value = saved || await login(name, secret, scope.userId, signal);
        try {
            await connect(value, scope, signal);
        } catch (error) {
            // Do not leave a newly created device behind on failed room checks.
            if (!saved && credentials !== value) await revokeSession(value);
            throw error;
        }
    }));
});

retry.addEventListener('click', () => {
    if (credentials && !session && !job) run(signal => connect(credentials, context, signal));
});

logout.addEventListener('click', () => {
    if (!credentials || job) return;
    run(async () => {
        const owned = credentials;
        clearLocal();
        notify('Завершение сессии…');
        if (await revokeSession(owned)) {
            const prefix = deviceStore(owned);
            localStorage.removeItem(prefix);
            for (const suffix of ['::matrix-sdk-crypto', '::matrix-sdk-crypto-meta']) {
                indexedDB.deleteDatabase(prefix + suffix);
            }
            notify('Сессия виджета завершена.', 'ok');
        } else {
            notify('Вы вышли на этом устройстве. Сервер не подтвердил выход. Проверьте сессии в Element.', 'error');
        }
    });
});

verify.addEventListener('click', () => {
    if (session && !job) session.verify();
});

send.addEventListener('click', () => {
    if (!session || job) return;
    run(async signal => {
        notify('Подготовка шифрования…');
        const id = await session.send(signal);
        signal.throwIfAborted();
        notify('Сервер принял зашифрованное сообщение.', 'ok');
        event.textContent = id;
        event.hidden = false;
    });
});

window.addEventListener('pageshow', event => { if (event.persisted) location.reload(); });
window.addEventListener('pagehide', () => {
    session?.close();
    password.value = '';
    job?.abort();
});
window.addEventListener('hashchange', () => {
    job?.abort();
    location.reload();
});
window.addEventListener('storage', e => {
    if (credentials && (e.key === null || (e.key === key && e.newValue !== JSON.stringify(credentials)))) {
        job?.abort();
        // Another tab owns the new value. Never delete or revoke that session.
        credentials = null;
        clearLocal();
        notify('Сессия изменена в другом окне.');
    }
});

try {
    context = parseContext(location.href);
    room.value = context.roomId;
    username.value = context.userId;
    username.readOnly = !!context.userId;
    $('room-block').hidden = !!context.roomId;
    if (context.roomId) {
        key = tokenKey(context);
        credentials = storedSession(context);
        if (credentials) run(signal => connect(credentials, context, signal));
    }
    refresh();
} catch (error) {
    form.hidden = true;
    notify(error instanceof UserError ? error.message : 'Разрешите этому сайту локальное хранилище.', 'error');
}
