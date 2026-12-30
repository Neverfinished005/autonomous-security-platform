import React, { useState } from "react";

export function Post({ title, text }) {
  const [open, setOpen] = useState(true);
  return (
    <section title={title} data-title={title}>
      <h2 onClick={() => setOpen(!open)}>{title}</h2>
      {open && <p>{text}</p>}
    </section>
  );
}
