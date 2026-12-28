import type { Account } from "./accounts";

export type Card = Pick<Account, "name"> & { website: string };

export const renderCard = (user: Card): string =>
  `<div title="${user.name}"><a href="${user.website}">${user.name}</a></div>`; // FINDING
