const { PeerServer } = require('peer');
const peerServer = PeerServer({
  port: 9000,
  path: '/myapp',
  proxied: true,
});
console.log('Сигнальный сервер PeerJS запущен на порту 9000');