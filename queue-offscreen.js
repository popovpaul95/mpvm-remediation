'use strict';

const queueJobs = new Set();
const queueCoordinatorUrl = chrome.runtime.getURL('background.js');

function queueProduct(version) {
  const parsed = String(version || '').match(/^(\d+)(?:\.(\d+))?/);
  return parsed ? { major: Number(parsed[1]), minor: Number(parsed[2] || 0) } : null;
}

function isQueueConnection(message) {
  try {
    const origin = new URL(message.origin);
    return ['https:', 'http:'].includes(origin.protocol) && origin.origin === message.origin
      && typeof message.token === 'string' && Boolean(message.token.trim())
      && Number.isFinite(message.deadline);
  } catch (_) { return false; }
}

function runQueueWorker({ origin, token, deadline }, pdql, limit, offset) {
  return new Promise((resolve, reject) => {
    const worker = new Worker('queue-worker.js');
    worker.onmessage = ({ data }) => {
      worker.terminate();
      if (data.ok) resolve(data.data);
      else reject(Object.assign(new Error(data.error), { timeout: data.timeout }));
    };
    worker.onerror = () => {
      worker.terminate();
      reject(new Error('Не удалось выполнить фоновый запрос очереди'));
    };
    worker.postMessage({ origin, token, deadline, pdql, limit, offset });
  });
}

async function buildBackgroundQueue(message) {
  const { id, origin, version } = message;
  const response = { type: 'vr-queue-result', id, origin };
  try {
    response.queue = await VR.queue({}, {
      product: queueProduct(version),
      pdql: async (pdql, limit, offset) => {
        const result = await runQueueWorker(message, pdql, limit, offset);
        if (VR.rows(result).some(row => !Object.hasOwn(row, 'Soft') || typeof VR.rowVal(row, 'Soft') !== 'string'
            || !(VR.num(VR.rowVal(row, 'N')) > 0))) {
          throw new Error('MP VM вернул неполные данные для групп очереди.');
        }
        return result;
      },
    });
  } catch (error) {
    response.error = error.message;
    response.timeout = error.timeout === true;
  }
  await chrome.runtime.sendMessage(response);
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type !== 'vr-queue-work' || sender.id !== chrome.runtime.id || sender.tab
      || sender.url !== queueCoordinatorUrl) return false;
  if (typeof message.id !== 'string' || !message.id || !isQueueConnection(message)) {
    sendResponse({ accepted: false });
    return false;
  }
  if (!queueJobs.has(message.id)) {
    queueJobs.add(message.id);
    buildBackgroundQueue(message).catch(() => {}).finally(() => queueJobs.delete(message.id));
  }
  sendResponse({ accepted: true });
  return false;
});
