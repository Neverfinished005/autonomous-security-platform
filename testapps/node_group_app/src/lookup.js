"use strict";
// One bug and one safe line the scanner also reports: `clean` holds only letters and digits.

function lookup(code) {
  const clean = String(code).replace(/[^A-Za-z0-9]/g, "");
  if (clean !== code) {
    return `<p>${code} is not a valid code</p>`;
  }
  return `<p>Searching near ${clean}</p>`;
}

module.exports = { lookup };
