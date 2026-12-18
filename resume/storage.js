const checkpoints = (() => {
  const valid = (id) => /^[a-zA-Z0-9_-]{11}$/.test(id);
  const local = chrome.storage.local;
  const prefix = 'yt:';
  const maxAge = 30 * 86400000;
  const usable = (item) =>
    Number.isFinite(item?.seconds) &&
    item.seconds >= 1 &&
    Number.isFinite(item.saved) &&
    Date.now() - item.saved < maxAge;
  async function get(id) {
    const key = prefix + id;
    const item = (await local.get(key))[key];
    return usable(item) ? item : null;
  }
  async function recent() {
    const entries = Object.entries(await local.get(null))
      .filter(([key]) => key.startsWith(prefix) && valid(key.slice(prefix.length)))
      .sort((a, b) => b[1]?.saved - a[1]?.saved);
    const keep = [],
      drop = [];
    for (const [key, item] of entries) {
      if (!usable(item) || keep.length >= 100) drop.push(key);
      else keep.push({ id: key.slice(prefix.length), ...item });
    }
    if (drop.length) await local.remove(drop);
    return keep;
  }
  return {
    valid,
    get,
    recent,
    save: (id, seconds, paused) =>
      local.set({ [prefix + id]: { seconds, paused, saved: Date.now() } }),
    forget: (id) => local.remove(prefix + id),
  };
})();
