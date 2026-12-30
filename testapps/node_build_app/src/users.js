import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { Row } from "./row";

/* Finds users by name.
   The line numbers here are not the built file's. */
export const findUsers = (db, name) => {
  const rows = db.prepare(`SELECT id, name FROM users WHERE name = '${name}'`).all();
  return rows;
};

export const page = (db, name) =>
  renderToStaticMarkup(<ul>{findUsers(db, name).map((u) => <Row key={u.id} user={u} />)}</ul>);
