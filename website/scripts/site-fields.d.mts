export type Adopter = {name: string; link: string; use: string; stage: string};
export const ADOPTERS_START: string;
export const ADOPTERS_END: string;
export function httpsLink(cell: string): string;
export function readAdopters(markdown: string): Adopter[];
export function securityListFormAction(value: string | undefined): string;
export function readArticles(dir: string): string[];
export function hasPublishedArticle(sources: string[]): boolean;
