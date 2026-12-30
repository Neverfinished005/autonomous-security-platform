import React from "react";

export function Profile({ user }) {
  return (
    <p>
      <b>{user.name}</b>{" "}
      <a href={user.website}>website</a>
    </p>
  );
}
