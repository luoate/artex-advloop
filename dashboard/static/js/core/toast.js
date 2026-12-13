let timer = null;

export function toast(message, ok = false) {
  const node = document.getElementById("toast");
  if (!node) return;
  node.textContent = message;
  node.className = "toast show" + (ok ? " ok" : "");
  clearTimeout(timer);
  timer = setTimeout(() => { node.className = "toast"; }, 5200);
}
