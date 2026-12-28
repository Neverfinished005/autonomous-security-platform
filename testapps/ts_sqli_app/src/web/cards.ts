import type { Account } from "./accounts";

export type Card = Pick<Account, "name">;

export const renderCard = (user: Card): string =>
  `<div title="${user.name}">${user.name}</div>`; // FINDING
