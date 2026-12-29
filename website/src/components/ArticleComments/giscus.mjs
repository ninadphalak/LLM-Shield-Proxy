// Settings of the reader comments under each article. Plain JavaScript, so that the tests and the
// check of the built site read the same values as the page does.

export const GISCUS_ORIGIN = 'https://giscus.app';

export const DISCUSSIONS_URL = 'https://github.com/ninadphalak/LLM-Shield-Proxy/discussions/categories/announcements';

/** An article has comments unless its front matter says `comments: false`. */
export function commentsEnabled(frontMatter) {
  return String(frontMatter.comments).toLowerCase() !== 'false';
}

/**
 * The attributes of the giscus script for one article.
 *
 * The thread is found by `specific` and not by `pathname`: the server answers with a slash at the
 * end of the address and links inside the site have none, so `pathname` would give one article two
 * threads. The term is the pathname without either slash.
 */
export function giscusAttributes(permalink, theme) {
  return {
    'data-repo': 'ninadphalak/LLM-Shield-Proxy',
    'data-repo-id': 'R_kgDOTqvWiA',
    'data-category': 'Announcements',
    'data-category-id': 'DIC_kwDOTqvWiM4DCfvA',
    'data-mapping': 'specific',
    'data-term': permalink.replace(/^\/+|\/+$/g, ''),
    'data-strict': '1',
    'data-reactions-enabled': '1',
    'data-input-position': 'top',
    'data-theme': theme,
    'data-lang': 'en',
    'data-loading': 'lazy',
  };
}

/** Remembers, for this browser tab only, that the reader pressed Show comments. */
export const PRESSED_KEY = 'article-comments-shown';

/**
 * Whether the comments may load with no press on this visit.
 *
 * Only on the way back from signing in: the address then has `giscus=`, and the reader pressed the
 * button earlier in the same tab. A link somebody else made with `?giscus=` in it loads nothing.
 */
export function mayLoadWithoutPress(search, pressedBefore) {
  return pressedBefore === true && new URLSearchParams(search).has('giscus');
}
