export function showNotice(message) {
  const box = document.createElement("div");
  box.className = "notice";
  box.innerHTML = message;
  document.body.appendChild(box);
}
