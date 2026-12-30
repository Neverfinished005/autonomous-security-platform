"use strict";
const { names } = require("@shop/api");

exports.page = (name) => `<p>${names(name).join(", ")}</p>`;
