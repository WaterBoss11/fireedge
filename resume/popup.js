const statusLine = document.getElementById('status');
const link = document.getElementById('resume');
const clear = document.querySelector('button');
function format(t) {
  const two = (n) => String(n).padStart(2, '0');
  return (
    (t >= 3600 ? Math.floor(t / 3600) + ':' : '') + two(Math.floor(t / 60) % 60) + ':' + two(t % 60)
  );
}
async function show() {
  const [last] = await checkpoints.recent();
  link.hidden = clear.hidden = !last;
  if (!last) {
    statusLine.textContent = 'Play a regular YouTube video to save your place automatically.';
    return;
  }
  statusLine.textContent =
    'Last YouTube checkpoint · ' +
    new Date(last.saved).toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: 'numeric',
      minute: '2-digit',
    });
  link.href = 'https://www.youtube.com/watch?v=' + last.id + '&t=' + last.seconds + 's';
  link.querySelector('time').textContent = format(last.seconds);
}
clear.addEventListener('click', async () => {
  if (clear.dataset.confirm !== 'yes') {
    clear.dataset.confirm = 'yes';
    clear.textContent = 'Clear all saved times?';
    return;
  }
  await chrome.storage.local.clear();
  await show();
});
show().catch(() => {
  statusLine.textContent = 'Could not read saved progress.';
});
