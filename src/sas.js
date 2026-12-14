// Matrix JS SDK VerificationPhase values. This module is also used unbundled by room widgets.
const READY = 3, STARTED = 4, CANCELLED = 5, DONE = 6;
const SAS = 'm.sas.v1', REQUEST = 'crypto.verificationRequestReceived';

// Only labels are localized. The SDK supplies all seven symbols, in order, and checks the MACs.
const labels = new Map(Array.from('🐶🐱🦁🐎🦄🐷🐘🐰🐼🐓🐧🐢🐟🐙🦋🌷🌳🌵🍄🌏🌙☁🔥🍌🍎🍓🌽🍕🎂❤😀🤖🎩👓🔧🎅👍☂⌛⏰🎁💡📕✏📎✂🔒🔑🔨☎🏁🚂🚲✈🚀🏆⚽🎸🎺🔔⚓🎧📁📌')
    .map((key, index) => [key, ('Собака|Кошка|Лев|Лошадь|Единорог|Свинья|Слон|Кролик|Панда|Петух|Пингвин|Черепаха|Рыба|Осьминог|Бабочка|Цветок|' +
        'Дерево|Кактус|Гриб|Глобус|Луна|Облако|Огонь|Банан|Яблоко|Клубника|Кукуруза|Пицца|Торт|Сердце|Улыбка|Робот|' +
        'Шляпа|Очки|Ключ гаечный|Санта|Палец вверх|Зонт|Песочные часы|Будильник|Подарок|Лампочка|Книга|Карандаш|Скрепка|Ножницы|Замок|Ключ|' +
        'Молоток|Телефон|Флаг|Поезд|Велосипед|Самолёт|Ракета|Кубок|Мяч|Гитара|Труба|Звонок|Якорь|Наушники|Папка|Кнопка').split('|')[index]]));

const css = `
:host{all:initial;color-scheme:dark;display:contents}
*{box-sizing:border-box}
dialog{border:none;border-radius:20px;padding:20px;margin:auto;background:#1a1b20;color:#fafafa;
    font:15px/1.45 system-ui,sans-serif;max-width:none;width:min(380px,100vw - 20px);
    max-height:calc(100dvh - 20px);overflow:auto;overscroll-behavior:contain;overflow-wrap:anywhere;direction:ltr}
dialog::backdrop{background:#000b}
h2{font-size:20px;line-height:1.2;letter-spacing:-.4px;margin:0}
p{margin:12px 0}
small{display:block;color:#b6bcc6;font-size:12px;font-weight:450;unicode-bidi:isolate}
button{color:#fafafa;background:#2c2e36;display:block;width:100%;margin:8px 0 0;padding:11px 12px;border:0;
    border-radius:12px;font:inherit;font-weight:600;cursor:pointer;min-height:44px;touch-action:manipulation;overflow-wrap:anywhere}
button:focus-visible{outline:2px solid #fff;outline-offset:1px}
button.primary{color:#0a2017;background:#74e5b7}
button.danger{color:#ffaaa5}
button.secondary{color:#c4c7cd;background:none}
button.device{text-align:left}
.grid{display:flex;flex-flow:row wrap;justify-content:center;gap:12px 0;margin:18px 0;direction:ltr}
.grid span{width:25%;display:block;text-align:center;line-height:1.25;font-size:clamp(23px,8vw,33px)}
.grid small{margin-top:5px;font-size:clamp(10px,3vw,12px);color:#d9dce2}
@media(max-height:400px){dialog{padding:12px}.grid{margin:10px 0;gap:6px 0}p{margin:6px 0}}
`;

function node(tag, text = '', className = '') {
    const element = document.createElement(tag);
    element.textContent = text;
    element.className = className;
    return element;
}

function button(label, fn, className = '') {
    const b = node('button', label, className);
    b.type = 'button';
    b.addEventListener('click', () => {
        if (b.isConnected && !b.disabled) {
            b.disabled = true;
            fn();
        }
    });
    return b;
}

function ownRequest(request, userId, deviceId) {
    return request.isSelfVerification && request.otherUserId === userId && !request.roomId &&
        (request.otherDeviceId ? request.otherDeviceId !== deviceId :
            // The outgoing flow only identifies its responder after .ready.
            request.initiatedByMe && request.phase < READY);
}

export function installSas(client) {
    const crypto = client.getCrypto();
    const user = client.getUserId(), device = client.getDeviceId();
    if (!crypto || !user || !device) throw new Error('Matrix crypto is not initialized');
    const host = node('div');
    host.setAttribute('data-matrix-sas', '');
    const root = host.attachShadow({ mode: 'open' });
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(css);
    root.adoptedStyleSheets = [sheet];
    const dialog = node('dialog');
    dialog.setAttribute('aria-labelledby', 'title');
    dialog.setAttribute('aria-live', 'polite');
    root.append(dialog);
    document.body.append(host);

    let active = null, disposed = false;
    function page(title, text, ...content) {
        const heading = node('h2', title);
        heading.id = 'title';
        heading.tabIndex = -1;
        dialog.replaceChildren(heading, node('p', text), ...content);
        if (!dialog.open) dialog.showModal();
        heading.focus({ preventScroll: true });
        dialog.scrollTop = 0;
    }
    function clear(cancel = false) {
        const flow = active;
        active = null;
        if (!flow) return;
        clearTimeout(flow.timer);
        flow.request?.off('change', flow.changed);
        flow.verifier?.off('show_sas', flow.show);
        if (cancel && flow.request?.pending) flow.request.cancel().catch(() => {});
    }
    function close() {
        clear(true);
        dialog.close();
        dialog.replaceChildren();
    }
    function result(flow, title, text, cancel = false) {
        if (active !== flow) return;
        clear(cancel);
        page(title, text, button('Закрыть', close));
    }
    function fail(flow) {
        result(flow, 'Сверка не завершена', 'Проверьте связь и повторите попытку.', true);
    }
    const cancelButton = () => button('Отмена', close, 'secondary');
    const waiting = text => page('Подтверждение сеанса', text, cancelButton());
    dialog.addEventListener('cancel', event => { event.preventDefault(); close(); });

    function showEmoji(flow, callbacks) {
        if (flow !== active || flow.shown || flow.confirming) return;
        const emoji = callbacks?.sas?.emoji;
        if (!Array.isArray(emoji) || emoji.length !== 7 || emoji.some(item => !item?.[0])) {
            return result(flow, 'Нет эмодзи', 'На втором устройстве выберите сверку по эмодзи.', true);
        }
        flow.shown = true;
        const grid = node('div', '', 'grid');
        for (const [symbol, description] of emoji) {
            const item = node('span', symbol);
            item.append(node('small', labels.get(symbol.replaceAll('\ufe0f', '')) || description));
            grid.append(item);
        }
        page('Сравните эмодзи', 'Все семь эмодзи должны совпасть в том же порядке на обоих устройствах.',
            node('small', 'Другой сеанс: ' + flow.request.otherDeviceId), grid,
            button('Совпадают', () => {
                if (flow !== active || flow.confirming) return;
                flow.confirming = true;
                waiting('Подтвердите совпадение на втором устройстве.');
                callbacks.confirm().then(() => { flow.confirmed = true; advance(flow); }).catch(() => fail(flow));
            }, 'primary'),
            button('Не совпадают', () => {
                if (active !== flow) return;
                result(flow, 'Эмодзи не совпали', 'Проверка отменена.');
                callbacks.mismatch();
            }, 'danger'), cancelButton());
    }

    function start(flow) {
        if (flow !== active || flow.starting) return;
        flow.starting = true;
        waiting('Устанавливаем защищённое соединение…');
        flow.request.startVerification(SAS).then(() => advance(flow)).catch(() => fail(flow));
    }

    function advance(flow) {
        if (flow !== active) return;
        const req = flow.request;
        // Rust drops otherDeviceId after completing or cancelling the flow.
        if (req.phase === CANCELLED || (req.phase !== DONE && !req.pending)) {
            return result(flow, 'Проверка отменена', req.cancellationCode === 'm.mismatched_sas'
                ? 'Эмодзи не совпали.' : 'Сверка не завершена на втором устройстве.');
        }
        if (req.phase === DONE) {
            if (flow.verified && flow.confirmed) {
                result(flow, 'Сверка завершена', 'Оба устройства подтвердили совпадение эмодзи.');
            }
            return;
        }
        if (!ownRequest(req, user, device) || (req.otherDeviceId && req.otherDeviceId !== flow.peer)) return fail(flow);
        if (!flow.consent) return;
        if (req.phase === READY && !flow.starting) {
            if (!req.otherPartySupportsMethod(SAS)) {
                return result(flow, 'Нет эмодзи', 'Второе устройство не поддерживает проверку по эмодзи.', true);
            }
            if (req.initiatedByMe) start(flow);
            else page('Подтверждение сеанса', 'Сеанс: ' + flow.peer,
                button('Сравнить эмодзи', () => start(flow), 'primary'), cancelButton());
        }
        if (req.phase === STARTED && !flow.verifier) {
            if (req.chosenMethod !== SAS || !req.verifier) return fail(flow);
            const verifier = flow.verifier = req.verifier;
            waiting('Получаем эмодзи…');
            flow.show = data => showEmoji(flow, data);
            verifier.on('show_sas', flow.show);
            verifier.verify().then(() => { flow.verified = true; advance(flow); }).catch(() => {
                if (active === flow && req.phase === CANCELLED) advance(flow);
                else fail(flow);
            });
            const callbacks = verifier.getShowSasCallbacks();
            if (callbacks) flow.show(callbacks);
        }
    }

    function observe(flow, req, initiated) {
        if (active !== flow || !ownRequest(req, user, device) || (req.otherDeviceId && req.otherDeviceId !== flow.peer) ||
            !req.pending || !!req.initiatedByMe !== initiated) {
            if (initiated && req.initiatedByMe && req.pending) req.cancel().catch(() => {});
            return fail(flow);
        }
        flow.request = req;
        flow.consent = initiated;
        flow.changed = () => advance(flow);
        req.on('change', flow.changed);
        flow.timer = setTimeout(() => result(flow, 'Время истекло', 'Запустите сверку заново.', true),
            Math.min(req.timeout ?? 600000, 600000));
        if (!initiated) {
            page('Запрос на сверку', 'Запускайте проверку только со своего устройства.',
                node('small', user), node('small', 'Другой сеанс: ' + flow.peer),
                button('Принять', () => {
                    if (flow !== active) return;
                    flow.consent = true;
                    waiting('Принимаем запрос…');
                    req.accept().then(flow.changed).catch(() => fail(flow));
                }, 'primary'), button('Отклонить', close, 'secondary'));
        }
        advance(flow);
    }

    function incoming(req) {
        if (disposed || active?.peer || !ownRequest(req, user, device) || req.initiatedByMe ||
            !req.pending || req.phase >= READY) return;
        const flow = active = { peer: req.otherDeviceId };
        observe(flow, req, false);
    }

    async function open() {
        if (disposed || active) return;
        const flow = active = {};
        waiting('Ищем другие сеансы…');
        try {
            const list = (await crypto.getUserDeviceInfo([user], true)).get(user);
            if (flow !== active) return;
            const options = [];
            for (const [id, info] of list || []) {
                if (!id || id === device || info.dehydrated || info.verified === -1) continue;
                const pick = button(info.displayName || 'Сеанс Matrix', () => {
                    if (active !== flow || flow.peer) return;
                    flow.peer = id;
                    waiting('Примите запрос на втором устройстве: ' + id);
                    crypto.requestDeviceVerification(user, id).then(req => observe(flow, req, true)).catch(() => fail(flow));
                }, 'device');
                pick.append(node('small', id));
                options.push(pick);
            }
            page('Подтвердить сеанс', options.length ? 'Выберите своё устройство для сверки.' : 'Других сеансов с ключами пока нет.',
                node('small', user), node('small', 'Текущий сеанс: ' + device), ...options,
                button('Обновить', () => { clear(); open(); }, 'secondary'), cancelButton());
        } catch { fail(flow); }
    }

    client.on(REQUEST, incoming);
    return {
        open,
        dispose() {
            if (disposed) return;
            disposed = true;
            client.off(REQUEST, incoming);
            close();
            host.remove();
        },
    };
}
