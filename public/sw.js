self.addEventListener('push', (event) => {
  const data = event.data ? event.data.json() : {};
  event.waitUntil(self.registration.showNotification('Approval Request', {
    body: 'Request ' + (data.requestId || ''),
    data: data,
  }));
});
self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const requestId = event.notification.data ? event.notification.data.requestId : '';
  event.waitUntil(clients.openWindow(requestId ? '/?request=' + encodeURIComponent(requestId) : '/'));
});
