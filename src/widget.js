import { parseContext, roomPattern, tokenKey, deviceStore, inspectSession, verifyKeys, UserError, message } from './protocol.js';

const $ = id => document.getElementById(id);
const form = $('connect');
const room = $('room');
const password = $('token');
const send = $('send');
const forget = $('forget');
const status = $('status');
const identity = $('identity');
const connected = $('connected');
const event = $('event');
$('preview').textContent = message;
let context, session, access, key, job;

function notify(text, state = '') {
    status.dataset.state = state;
    status.textContent = text;
}

function refresh() {
    form.hidden = Boolean(session);
    connected.hidden = !session;
    identity.hidden = !(session || context?.roomId);
    identity.textContent = session ? [session.userId, session.roomId].join('\n') : context?.roomId || '';
    forget.hidden = !(access || session);
    for (const el of [send, room, password, $('submit')]) el.disabled = !!job;
}

function removeToken() {
    try {
        if (key && localStorage.getItem(key) === access) localStorage.removeItem(key);
    } catch { notify('Хранилище недоступно. Удалите данные сайта в браузере.', 'error'); }
    access = session = null;
    password.value = '';
    event.hidden = true;
    event.textContent = '';
    refresh();
}

function invalid() {
    job?.abort(new UserError('Токен недействителен. Введите новый.'));
    removeToken();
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

async function connect(token, scope, signal) {
    notify('Проверка сессии…');
    const checked = await inspectSession(token, scope, invalid, signal);
    signal.throwIfAborted();
    verifyKeys(checked.published, JSON.parse(localStorage.getItem(deviceStore(checked)) || 'null'), checked.deviceId);
    localStorage.setItem(key, token);
    access = token;
    session = checked;
    password.value = '';
    notify('');
}

form.addEventListener('submit', e => {
    e.preventDefault();
    if (!context || session || job) return;
    const scope = { ...context, roomId: context.roomId || room.value.trim() };
    if (!roomPattern.test(scope.roomId)) return notify('Укажите ID комнаты, начинающийся с !', 'error');
    const token = password.value.trim();
    if (!token || /\s/.test(token)) return notify('Проверьте токен.', 'error');
    key = tokenKey(scope);
    password.value = '';
    run(signal => connect(token, scope, signal));
});

forget.addEventListener('click', () => {
    job?.abort();
    notify('');
    removeToken();
});

send.addEventListener('click', () => {
    if (!session || job) return;
    run(async signal => {
        notify('Подготовка шифрования…');
        const { encryptAndSend } = await import('./encrypt.js');
        signal.throwIfAborted();
        const id = await encryptAndSend(session, access, invalid, signal, notify);
        signal.throwIfAborted();
        notify('Сервер принял зашифрованное сообщение.', 'ok');
        event.textContent = id;
        event.hidden = false;
    });
});

window.addEventListener('pagehide', () => job?.abort());
// Element may reuse an iframe when the room in the fragment changes.
window.addEventListener('hashchange', () => {
    job?.abort();
    location.reload();
});
window.addEventListener('storage', e => {
    if (access && (e.key === null || (e.key === key && e.newValue !== access))) {
        job?.abort();
        removeToken();
        notify('Сессия изменена в другом окне.');
    }
});

try {
    context = parseContext(location.href);
    room.value = context.roomId;
    $('room-block').hidden = !!context.roomId;
    if (context.roomId) {
        key = tokenKey(context);
        access = localStorage.getItem(key);
        if (access) run(signal => connect(access, context, signal));
    }
    refresh();
} catch (error) {
    form.hidden = true;
    notify(error instanceof UserError ? error.message : 'Разрешите этому сайту локальное хранилище.', 'error');
}
