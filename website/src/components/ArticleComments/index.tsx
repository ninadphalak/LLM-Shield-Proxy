import {useEffect, useRef, useState, type ReactNode} from 'react';
import Link from '@docusaurus/Link';
import {useBlogPost} from '@docusaurus/plugin-content-blog/client';
import {useColorMode} from '@docusaurus/theme-common';
import Heading from '@theme/Heading';
import {
  DISCUSSIONS_URL,
  GISCUS_ORIGIN,
  PRESSED_KEY,
  commentsEnabled,
  giscusAttributes,
  mayLoadWithoutPress,
} from './giscus.mjs';
import styles from './styles.module.css';

/**
 * Reader comments, kept in the repository's GitHub Discussions and shown by giscus.
 *
 * Nothing is loaded from another origin until the reader asks: the page holds a button, and the
 * script is added on the press. The one exception is the return from signing in: GitHub sends the
 * reader back with `?giscus=` in the address. That loads the script again only for a reader who
 * pressed the button earlier in the same tab, so a link made by somebody else loads nothing.
 *
 * Give it a `key` per article, so that a press on one article does not carry over to the next.
 */
export default function ArticleComments(): ReactNode {
  const {metadata, frontMatter} = useBlogPost();
  const {colorMode} = useColorMode();
  const [shown, setShown] = useState(false);
  const [failed, setFailed] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const theme = useRef<string>(colorMode);
  const frameSpoke = useRef(false);
  const signedIn = useRef(false);
  const enabled = commentsEnabled(frontMatter);

  // Before the frame has sent its first message it may still be a blank page, which takes no message.
  function sendTheme(): void {
    if (!frameSpoke.current) return;
    const frame = box.current?.querySelector<HTMLIFrameElement>('iframe.giscus-frame');
    frame?.contentWindow?.postMessage({giscus: {setConfig: {theme: theme.current}}}, GISCUS_ORIGIN);
  }

  // A reader's own press is remembered for this tab, so that only they come back to open comments.
  function pressedBefore(): boolean {
    try {
      return window.sessionStorage.getItem(PRESSED_KEY) === '1';
    } catch {
      return false;
    }
  }

  function show(): void {
    try {
      window.sessionStorage.setItem(PRESSED_KEY, '1');
    } catch {
      // Storage is switched off: the comments still open now; after signing in the button shows again.
    }
    setShown(true);
  }

  useEffect(() => {
    if (!mayLoadWithoutPress(window.location.search, pressedBefore())) return;
    signedIn.current = true;
    setShown(true);
  }, []);

  useEffect(() => {
    theme.current = colorMode;
    sendTheme();
  }, [colorMode]);

  useEffect(() => {
    const container = box.current;
    if (!shown || !container) return undefined;
    // The reader may switch light and dark while the frame is loading, so say it once the frame speaks.
    const onMessage = (event: MessageEvent): void => {
      if (frameSpoke.current || event.origin !== GISCUS_ORIGIN) return;
      frameSpoke.current = true;
      sendTheme();
    };
    window.addEventListener('message', onMessage);
    const script = document.createElement('script');
    script.src = `${GISCUS_ORIGIN}/client.js`;
    script.async = true;
    script.crossOrigin = 'anonymous';
    script.onerror = () => setFailed(true);
    for (const [name, value] of Object.entries(giscusAttributes(metadata.permalink, theme.current))) {
      script.setAttribute(name, value);
    }
    container.appendChild(script);
    // Back from signing in, the reader is at the top of the page. Return them to the comments.
    if (signedIn.current) container.scrollIntoView();
    return () => {
      window.removeEventListener('message', onMessage);
      container.replaceChildren();
      frameSpoke.current = false;
    };
  }, [shown, metadata.permalink]);

  if (!enabled) return null;
  return (
    <section className={styles.section} data-article-comments="">
      <Heading as="h2">Comments</Heading>
      {!shown && (
        <button className="button button--secondary" type="button" onClick={show}>
          Show comments
        </button>
      )}
      <p className={styles.note}>
        Comments are kept in this project's GitHub Discussions. Showing them loads a script from
        giscus.app, and you need a GitHub account to write one. If you sign in, your browser keeps
        that sign-in for this site.
      </p>
      <p className={styles.note}>
        You can skip the script <Link to={DISCUSSIONS_URL}>or read and write them on GitHub</Link>.
      </p>
      {failed && (
        <p className={styles.note} role="alert">
          The comments did not load. The link above still works.
        </p>
      )}
      {shown && <div id="comments" className={`giscus ${styles.frame}`} ref={box} />}
    </section>
  );
}
