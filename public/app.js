// =================== КОНФИГУРАЦИЯ ===================
const SIGNAL_HOST = '0.peerjs.com'; // Замени на адрес своего сервера после деплоя!
const SIGNAL_PORT = 443;
const SIGNAL_PATH = '/';
const SIGNAL_SECURE = true;

// =================== ХРАНИЛИЩЕ ДАННЫХ ===================
let peer, ourKeyPair;
let connections = new Map(); // peerId -> { conn, publicKey, nickname }
let groups = new Map();      // groupId -> { name, key, members: Set(peerId) }
let activeChat = null;       // { type: 'peer'|'group', id: string }

// =================== НИКНЕЙМЫ ===================
let myNickname = localStorage.getItem('peerchat-nickname') || 'Я';
let peerNames = new Map();   // peerId -> имя

function loadPeerNames() {
  const saved = localStorage.getItem('peerchat-peernames');
  if (saved) {
    try {
      peerNames = new Map(JSON.parse(saved));
    } catch(e) { peerNames = new Map(); }
  }
}

function savePeerNames() {
  localStorage.setItem('peerchat-peernames', JSON.stringify(Array.from(peerNames.entries())));
}

function getPeerName(peerId) {
  return peerNames.get(peerId) || peerId.substring(0, 8) + '...';
}

// =================== ИНИЦИАЛИЗАЦИЯ КЛЮЧЕЙ ===================
function initEncryption() {
  const saved = localStorage.getItem('peerchat-keypair');
  if (saved) {
    const parsed = JSON.parse(saved);
    ourKeyPair = {
      publicKey: nacl.util.decodeBase64(parsed.publicKey),
      secretKey: nacl.util.decodeBase64(parsed.secretKey)
    };
  } else {
    ourKeyPair = nacl.box.keyPair();
    localStorage.setItem('peerchat-keypair', JSON.stringify({
      publicKey: nacl.util.encodeBase64(ourKeyPair.publicKey),
      secretKey: nacl.util.encodeBase64(ourKeyPair.secretKey)
    }));
  }
}

// =================== ШИФРОВАНИЕ ===================
function encryptMessage(text, theirPublicKey) {
  const nonce = nacl.randomBytes(nacl.box.nonceLength);
  const messageUint8 = nacl.util.decodeUTF8(text);
  const encrypted = nacl.box(messageUint8, nonce, theirPublicKey, ourKeyPair.secretKey);
  const fullMessage = new Uint8Array(nonce.length + encrypted.length);
  fullMessage.set(nonce);
  fullMessage.set(encrypted, nonce.length);
  return nacl.util.encodeBase64(fullMessage);
}

function decryptMessage(encryptedBase64, theirPublicKey) {
  try {
    const fullMessage = nacl.util.decodeBase64(encryptedBase64);
    const nonce = fullMessage.slice(0, nacl.box.nonceLength);
    const encrypted = fullMessage.slice(nacl.box.nonceLength);
    const decrypted = nacl.box.open(encrypted, nonce, theirPublicKey, ourKeyPair.secretKey);
    if (!decrypted) throw new Error('Decryption failed');
    return nacl.util.encodeUTF8(decrypted);
  } catch (e) {
    return '[Не удалось расшифровать]';
  }
}

// Симметричное шифрование для групп
function encryptGroupMessage(text, groupKey) {
  const nonce = nacl.randomBytes(24); // secretbox nonce = 24
  const messageUint8 = nacl.util.decodeUTF8(text);
  const encrypted = nacl.secretbox(messageUint8, nonce, groupKey);
  const fullMessage = new Uint8Array(nonce.length + encrypted.length);
  fullMessage.set(nonce);
  fullMessage.set(encrypted, nonce.length);
  return nacl.util.encodeBase64(fullMessage);
}

function decryptGroupMessage(encryptedBase64, groupKey) {
  try {
    const fullMessage = nacl.util.decodeBase64(encryptedBase64);
    const nonce = fullMessage.slice(0, 24);
    const encrypted = fullMessage.slice(24);
    const decrypted = nacl.secretbox.open(encrypted, nonce, groupKey);
    if (!decrypted) throw new Error('Decryption failed');
    return nacl.util.encodeUTF8(decrypted);
  } catch (e) {
    return '[Групповое: не удалось расшифровать]';
  }
}

// =================== PEERJS И СОЕДИНЕНИЯ ===================
function initPeer() {
  peer = new Peer(undefined, {
    host: SIGNAL_HOST,
    port: SIGNAL_PORT,
    path: SIGNAL_PATH,
    secure: SIGNAL_SECURE
  });

  peer.on('open', (id) => {
    document.getElementById('my-id').textContent = id;
  });

  peer.on('connection', (conn) => {
    setupConnection(conn);
  });

  peer.on('error', (err) => console.error('Peer error:', err));
}

function connectToPeer(peerId) {
  if (connections.has(peerId)) return Promise.resolve(connections.get(peerId));
  return new Promise((resolve, reject) => {
    const conn = peer.connect(peerId, { reliable: true });
    let resolved = false;
    conn.on('open', () => {
      if (!resolved) {
        resolved = true;
        setupConnection(conn);
        const checkReady = () => {
          if (connections.has(peerId)) {
            resolve(connections.get(peerId));
          } else {
            setTimeout(checkReady, 100);
          }
        };
        checkReady();
      }
    });
    conn.on('error', (err) => {
      if (!resolved) { resolved = true; reject(err); }
    });
  });
}

function setupConnection(conn) {
  const peerId = conn.peer;
  connections.set(peerId, { conn, publicKey: null, nickname: null });

  conn.on('open', () => {
    // Обмен ключами
    conn.send({ type: '__pubkey__', data: nacl.util.encodeBase64(ourKeyPair.publicKey) });
    conn.send({ type: '__pubkey_req__' });
    // Обмен никнеймами
    conn.send({ type: '__nickname__', data: myNickname });
    conn.send({ type: '__nickname_req__' });
  });

  conn.on('data', (payload) => {
    if (!payload || !payload.type) return;

    // === Публичные ключи ===
    if (payload.type === '__pubkey__') {
      const pubKey = nacl.util.decodeBase64(payload.data);
      const entry = connections.get(peerId);
      if (entry) entry.publicKey = pubKey;
    }
    else if (payload.type === '__pubkey_req__') {
      conn.send({ type: '__pubkey__', data: nacl.util.encodeBase64(ourKeyPair.publicKey) });
    }

    // === Никнеймы ===
    else if (payload.type === '__nickname__') {
      const name = payload.data;
      const entry = connections.get(peerId);
      if (entry) {
        entry.nickname = name;
        peerNames.set(peerId, name);
        savePeerNames();
      }
    }
    else if (payload.type === '__nickname_req__') {
      conn.send({ type: '__nickname__', data: myNickname });
    }

    // === Групповые приглашения ===
    else if (payload.type === 'group_invite') {
      handleGroupInvite(peerId, payload);
    }
    // === Групповые сообщения ===
    else if (payload.type === 'group_message') {
      handleGroupMessage(peerId, payload);
    }
    // === Личные сообщения ===
    else if (payload.type === 'message') {
      const entry = connections.get(peerId);
      if (entry && entry.publicKey) {
        const decrypted = decryptMessage(payload.data, entry.publicKey);
        addMessageToChat(peerId, decrypted, 'in');
        saveHistory(peerId, { text: decrypted, direction: 'in' });
      }
    }
  });

  conn.on('close', () => {
    connections.delete(peerId);
  });
}

// =================== РАБОТА С ГРУППАМИ ===================
function generateId() {
  return Math.random().toString(36).substr(2, 9);
}

async function createGroup(name, memberIds) {
  const groupId = generateId();
  const groupKey = nacl.randomBytes(32); // 256 бит
  const members = new Set(memberIds);
  members.add(peer.id);

  groups.set(groupId, { name, key: groupKey, members });

  // Соединяемся со всеми
  for (const mid of members) {
    if (mid === peer.id) continue;
    try {
      await connectToPeer(mid);
    } catch (e) {
      members.delete(mid);
    }
  }

  // Отправляем приглашения
  for (const mid of members) {
    if (mid === peer.id) continue;
    const entry = connections.get(mid);
    if (!entry || !entry.publicKey) continue;
    const invite = {
      type: 'group_invite',
      groupId,
      name,
      members: Array.from(members),
      groupKeyEncrypted: encryptMessage(
        nacl.util.encodeBase64(groupKey), entry.publicKey
      )
    };
    entry.conn.send(invite);
  }

  addGroupToUI(groupId, name);
  showChat('group', groupId);
}

function handleGroupInvite(senderId, payload) {
  const { groupId, name, members, groupKeyEncrypted } = payload;
  const entry = connections.get(senderId);
  if (!entry || !entry.publicKey) return;

  const groupKeyBase64 = decryptMessage(groupKeyEncrypted, entry.publicKey);
  const groupKey = nacl.util.decodeBase64(groupKeyBase64);
  const memberSet = new Set(members);
  memberSet.add(peer.id);

  groups.set(groupId, { name, key: groupKey, members: memberSet });

  for (const mid of memberSet) {
    if (mid === peer.id || mid === senderId) continue;
    connectToPeer(mid).catch(console.error);
  }

  addGroupToUI(groupId, name);
}

function handleGroupMessage(senderId, payload) {
  const { groupId, encryptedText } = payload;
  const group = groups.get(groupId);
  if (!group) return;

  const decrypted = decryptGroupMessage(encryptedText, group.key);
  if (decrypted.startsWith('[Групповое:')) return;

  addMessageToChat(groupId, decrypted, 'in', senderId, true); // показываем имя
  saveHistory(groupId, { text: decrypted, direction: 'in', sender: senderId });
}

function sendGroupMessage(groupId, text) {
  const group = groups.get(groupId);
  if (!group) return;

  const encryptedText = encryptGroupMessage(text, group.key);
  const payload = { type: 'group_message', groupId, encryptedText };

  for (const mid of group.members) {
    if (mid === peer.id) continue;
    const entry = connections.get(mid);
    if (entry && entry.conn.open) {
      entry.conn.send(payload);
    }
  }

  addMessageToChat(groupId, text, 'out');
  saveHistory(groupId, { text, direction: 'out' });
}

// =================== ИСТОРИЯ СООБЩЕНИЙ ===================
const history = new Map(); // chatKey -> [сообщения]

function saveHistory(chatKey, msg) {
  if (!history.has(chatKey)) history.set(chatKey, []);
  history.get(chatKey).push(msg);
}

function loadHistory(chatKey) {
  const messagesDiv = document.getElementById('messages');
  messagesDiv.innerHTML = '';
  const msgs = history.get(chatKey) || [];
  for (const msg of msgs) {
    const showName = msg.sender && msg.direction === 'in';
    addMessageToChat(chatKey, msg.text, msg.direction, msg.sender, showName);
  }
}

// =================== UI ===================
function addChatToList(chatKey, title) {
  const list = document.getElementById('chat-list');
  if (list.querySelector(`[data-chat="${chatKey}"]`)) return; // уже есть
  const div = document.createElement('div');
  div.className = 'chat-item';
  div.textContent = title;
  div.dataset.chat = chatKey;
  div.addEventListener('click', () => {
    const [type, id] = chatKey.split('_');
    showChat(type, id);
  });
  list.appendChild(div);
}

function addGroupToUI(groupId, name) {
  addChatToList(`group_${groupId}`, name);
}

function addPeerToUI(peerId) {
  addChatToList(`peer_${peerId}`, getPeerName(peerId));
}

function showChat(type, id) {
  activeChat = { type, id };
  document.getElementById('active-chat-header').textContent =
    type === 'group' ? groups.get(id)?.name || 'Группа' : getPeerName(id);
  document.getElementById('input-area').style.display = 'flex';
  const chatKey = (type === 'group') ? id : id;
  loadHistory(chatKey);

  // Подсветка активного чата
  document.querySelectorAll('.chat-item').forEach(el => el.classList.remove('active'));
  const chatEl = document.querySelector(`.chat-item[data-chat="${type}_${id}"]`);
  if (chatEl) chatEl.classList.add('active');
}

function addMessageToChat(chatKey, text, direction, sender, showName = false) {
  if (activeChat && 
      ((activeChat.type === 'peer' && activeChat.id === chatKey) ||
       (activeChat.type === 'group' && activeChat.id === chatKey))) {
    const messagesDiv = document.getElementById('messages');
    const wrapper = document.createElement('div');
    wrapper.className = `message-wrapper ${direction}`;

    if (showName && sender) {
      const nameDiv = document.createElement('div');
      nameDiv.className = 'message-sender';
      nameDiv.textContent = getPeerName(sender);
      wrapper.appendChild(nameDiv);
    }

    const msgDiv = document.createElement('div');
    msgDiv.className = 'message';
    msgDiv.textContent = text;
    wrapper.appendChild(msgDiv);
    messagesDiv.appendChild(wrapper);
    messagesDiv.scrollTop = messagesDiv.scrollHeight;
  }
}

// =================== ОТПРАВКА СООБЩЕНИЙ И КНОПКИ ===================
document.addEventListener('DOMContentLoaded', () => {
  initEncryption();
  loadPeerNames();
  initPeer();

  // Никнейм
  document.getElementById('nickname-input').value = myNickname;
  document.getElementById('save-nickname').addEventListener('click', () => {
    const newNick = document.getElementById('nickname-input').value.trim() || 'Я';
    myNickname = newNick;
    localStorage.setItem('peerchat-nickname', newNick);
    for (const [pid, entry] of connections.entries()) {
      if (entry.conn && entry.conn.open) {
        entry.conn.send({ type: '__nickname__', data: newNick });
      }
    }
  });

  // Отправка сообщения
  const sendBtn = document.getElementById('send-btn');
  const messageInput = document.getElementById('message-input');
  sendBtn.addEventListener('click', () => {
    const text = messageInput.value.trim();
    if (!text || !activeChat) return;

    if (activeChat.type === 'peer') {
      const entry = connections.get(activeChat.id);
      if (!entry || !entry.publicKey) {
        alert('Нет соединения с этим пиром');
        return;
      }
      const encrypted = encryptMessage(text, entry.publicKey);
      entry.conn.send({ type: 'message', data: encrypted });
      addMessageToChat(activeChat.id, text, 'out');
      saveHistory(activeChat.id, { text, direction: 'out' });
    } else if (activeChat.type === 'group') {
      sendGroupMessage(activeChat.id, text);
    }
    messageInput.value = '';
  });
  messageInput.addEventListener('keypress', (e) => {
    if (e.key === 'Enter') sendBtn.click();
  });

  // Личный чат
  document.getElementById('new-chat-btn').addEventListener('click', () => {
    document.getElementById('peer-modal').style.display = 'flex';
  });
  document.getElementById('close-peer-modal').addEventListener('click', () => {
    document.getElementById('peer-modal').style.display = 'none';
  });
  document.getElementById('start-peer-chat').addEventListener('click', () => {
    const peerId = document.getElementById('peer-id-input').value.trim();
    if (!peerId) return;
    connectToPeer(peerId).then(() => {
      addPeerToUI(peerId);
      showChat('peer', peerId);
      document.getElementById('peer-modal').style.display = 'none';
    }).catch(err => alert('Не удалось подключиться: ' + err));
  });

  // Групповой чат
  document.getElementById('new-group-btn').addEventListener('click', () => {
    document.getElementById('group-modal').style.display = 'flex';
  });
  document.getElementById('close-group-modal').addEventListener('click', () => {
    document.getElementById('group-modal').style.display = 'none';
  });
  document.getElementById('create-group-btn').addEventListener('click', () => {
    const name = document.getElementById('group-name-input').value.trim() || 'Без названия';
    const membersStr = document.getElementById('group-members-input').value.trim();
    if (!membersStr) return;
    const memberIds = membersStr.split(',').map(s => s.trim()).filter(Boolean);
    createGroup(name, memberIds).then(() => {
      document.getElementById('group-modal').style.display = 'none';
    });
  });
});