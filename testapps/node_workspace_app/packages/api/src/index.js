"use strict";
const ms = require("ms");
const { open, findUsers } = require("@shop/db");

exports.names = (name) => findUsers(open(), name).map((user) => user.name.toUpperCase());
exports.age = () => ms("1h");
