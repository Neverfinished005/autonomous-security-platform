"use strict";
// The same class of bug in two different functions.

function header(text) {
  return `<header>${text}</header>`;
}

function footer(text) {
  return `<footer>${text}</footer>`;
}

module.exports = { header, footer };
