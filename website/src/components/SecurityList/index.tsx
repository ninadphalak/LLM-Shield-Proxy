import type {ReactNode} from 'react';
import Head from '@docusaurus/Head';
import useDocusaurusContext from '@docusaurus/useDocusaurusContext';
import styles from './styles.module.css';

/**
 * The security announcement list, switched on by one value: `securityListFormUrl` in
 * docusaurus.config.ts. While it is empty, nothing in `WhenListOn` is rendered, so the page
 * never shows a form that goes nowhere.
 *
 * The form is plain HTML. It loads no script, sets no cookie and posts straight to the list
 * provider. `no-referrer` keeps the browser from telling the provider which page the reader
 * came from.
 */
function useFormUrl(): string {
  const {siteConfig} = useDocusaurusContext();
  const url = siteConfig.customFields?.securityListFormUrl;
  return typeof url === 'string' ? url : '';
}

export function WhenListOn({children}: {children: ReactNode}): ReactNode {
  return useFormUrl() ? children : null;
}

export default function SecurityListForm(): ReactNode {
  const url = useFormUrl();
  if (!url) return null;
  return (
    <>
      <Head>
        <meta name="referrer" content="no-referrer" />
      </Head>
      <form className={styles.form} action={url} method="post" rel="noreferrer">
        <label htmlFor="security-list-email">Email address</label>
        <div className={styles.row}>
          <input
            id="security-list-email"
            className={styles.input}
            type="email"
            name="email"
            required
            autoComplete="email"
          />
          {/* Part of the provider's documented plain-HTML form. */}
          <input type="hidden" name="embed" value="1" />
          <button className="button button--primary" type="submit">
            Subscribe
          </button>
        </div>
      </form>
    </>
  );
}
