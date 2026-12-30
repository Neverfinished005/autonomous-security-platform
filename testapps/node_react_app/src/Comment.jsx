import React from "react";
import { shorten } from "./format.js";

export function Comment({ author, text }) {
  const body = shorten(text, 2000);
  return (
    <article className="comment">
      <h4>{author}</h4>
      <div className="body" dangerouslySetInnerHTML={{ __html: body }} />
    </article>
  );
}
