"use strict";
// User cards as HTML. renderCard puts the name and the website into the markup unescaped: XSS.

function renderCard(user) {
  return `<div class="card" title="${user.name}"><a href="${user.website}">${user.name}</a></div>`; // FINDING
}

module.exports = { renderCard };
