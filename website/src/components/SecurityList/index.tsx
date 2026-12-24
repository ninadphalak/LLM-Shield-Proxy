import type {ReactNode} from 'react';
import Head from '@docusaurus/Head';
import Link from '@docusaurus/Link';
import useDocusaurusContext from '@docusaurus/useDocusaurusContext';
import Heading from '@theme/Heading';
import styles from './styles.module.css';

/**
 * The security announcement list, switched on by one value: `securityListFormUrl` in
 * docusaurus.config.ts. While it is empty, nothing in `WhenListOn` is rendered, so the page
 * never shows a form that goes nowhere.
 *
 * The form is plain HTML. It loads no script, sets no cookie and posts one field, the email
 * address, straight to the list provider, the same body `llm-shield-proxy subscribe` sends.
 * `rel="noreferrer"` keeps the browser from telling the provider which page the reader came
 * from. The answer opens in the same tab, because the provider may ask for a CAPTCHA or show
 * what is wrong with the address.
 */
function useFormUrl(): string {
  const {siteConfig} = useDocusaurusContext();
  const url = siteConfig.customFields?.securityListFormUrl;
  return typeof url === 'string' ? url : '';
}

export function WhenListOn({children}: {children: ReactNode}): ReactNode {
  return useFormUrl() ? children : null;
}

/** The ids are fixed, so put one form on a page. */
function SignupForm(): ReactNode {
  const url = useFormUrl();
  if (!url) return null;
  return (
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
          aria-describedby="security-list-note"
        />
        <button className="button button--primary" type="submit">
          Subscribe
        </button>
      </div>
      <p id="security-list-note" className={styles.note}>
        You get security fixes and releases that change how the proxy behaves: a few plain-text
        mails a year, with no open or click tracking. Your address goes to Buttondown, which runs
        the list (<Link href="https://buttondown.com/legal/privacy">its privacy policy</Link>). You
        confirm it from the first mail, and every mail has an unsubscribe link.
      </p>
    </form>
  );
}

/** The form for the security announcements page, which says the rest in its own text. */
export default function SecurityListForm(): ReactNode {
  return (
    <>
      <Head>
        <meta name="referrer" content="no-referrer" />
      </Head>
      <SignupForm />
    </>
  );
}

/** The form with a heading, for the end of any other page. */
export function SubscribeSection(): ReactNode {
  return (
    <WhenListOn>
      <section className={styles.section}>
        <Heading as="h2">Get security fixes and releases by email</Heading>
        <SignupForm />
        <p className={styles.note}>
          <Link to="/docs/security-announcements">What is stored, and the routes that need no email</Link>
        </p>
      </section>
    </WhenListOn>
  );
}
