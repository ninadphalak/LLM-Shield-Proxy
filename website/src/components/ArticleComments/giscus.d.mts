export const GISCUS_ORIGIN: string;
export const DISCUSSIONS_URL: string;
export function commentsEnabled(frontMatter: object & {comments?: unknown}): boolean;
export function giscusAttributes(permalink: string, theme: string): Record<string, string>;
