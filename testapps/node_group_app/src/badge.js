"use strict";
// One bug, reported on two lines.

function badge(label) {
  const inner = `<b>${label}</b>`;
  return `<span>${inner}</span>`;
}

module.exports = { badge };
