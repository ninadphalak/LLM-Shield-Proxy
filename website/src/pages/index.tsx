import type {ReactNode} from 'react';
import clsx from 'clsx';
import Link from '@docusaurus/Link';
import Head from '@docusaurus/Head';
import useDocusaurusContext from '@docusaurus/useDocusaurusContext';
import useBrokenLinks from '@docusaurus/useBrokenLinks';
import Layout from '@theme/Layout';
import Heading from '@theme/Heading';
import CodeBlock from '@theme/CodeBlock';
import {SubscribeSection} from '@site/src/components/SecurityList';

import styles from './index.module.css';

/**
 * The home page answers three questions, in order, and links out for everything else:
 * what is this, can I see it work in a minute, and which of the four packages do I want.
 * Depth (architecture, compliance, results, research) lives one click away in the tabs and the
 * footer, not on this page.
 */

// The last two lines of the demo block in docs/proxy.md. They work in bash and in PowerShell.
const TRY_IT = `pip install llm-shield-proxy
llm-shield-proxy demo`;

// The OpenAI example of docs/proxy.md, which CI runs against the image built from each commit.
const START_PROXY = String.raw`docker run -d --name shield -p 127.0.0.1:8000:8000 \
  -e VALID_VIRTUAL_KEYS=sk-my-client-key \
  -e OPENAI_API_KEY \
  ghcr.io/ninadphalak/llm-shield-proxy:latest`;

const CHANGE_CLIENT = `from openai import OpenAI

client = OpenAI(api_key="sk-my-client-key", base_url="http://localhost:8000/v1")`;

type ExchangeProps = {sent: ReactNode; received: ReactNode; back: ReactNode};

/**
 * What one request looked like at each step. Labels stand beside the text on a wide screen and
 * above it on a phone, where a code block cut off the replaced value.
 */
function Exchange({sent, received, back}: ExchangeProps): ReactNode {
  return (
    <dl className={styles.exchange}>
      <dt>Your app sent</dt>
      <dd>{sent}</dd>
      <dt>The provider received</dt>
      <dd>{received}</dd>
      <dt>Your app got back</dt>
      <dd>{back}</dd>
    </dl>
  );
}

type Package = {
  name: string;
  to: string;
  install: string;
  forWho: string;
  what: string;
};

const PACKAGES: Package[] = [
  {
    name: 'LLM-Shield-Proxy',
    to: '/docs/proxy',
    install: 'pip install llm-shield-proxy',
    forWho: 'For teams calling an LLM API',
    what: 'A self-hosted proxy that hides personal data and secrets before a request reaches the model provider, and puts the real values back in the streamed reply.',
  },
  {
    name: 'Leak Benchmark',
    to: '/docs/conformance',
    install: 'pip install pii-leak-benchmark',
    forWho: 'For anyone running an LLM gateway',
    what: 'Tests whether any OpenAI-compatible gateway sends personal data to its provider, in about a minute, with no API key.',
  },
  {
    name: 'mcp-ssrf-check',
    to: '/docs/mcp-ssrf-check',
    install: 'pip install mcp-ssrf-check',
    forWho: 'For MCP server authors',
    what: 'Checks your own MCP server for missing Host and Origin checks, forged sessions, and tools that can be made to fetch loopback.',
  },
  {
    name: 'chunk-invariance',
    to: '/docs/chunk-invariance',
    install: 'pip install chunk-invariance',
    forWho: 'For guardrail and redactor authors',
    what: 'A one-line test assertion that fails when a value split across two stream chunks slips through your filter.',
  },
];

const STEPS = [
  {title: 'Your app sends a request', body: 'Same OpenAI or Anthropic SDK, pointed at the proxy.'},
  {title: 'The provider sees made-up values', body: 'Emails, card numbers, SSNs and keys are replaced with made-up values of the same kind before the request leaves.'},
  {title: 'Your app gets real values back', body: 'The streamed reply is restored as it arrives, even when a made-up value is split across events.'},
];

const FAQ = [
  {
    q: 'What is LLM-Shield-Proxy?',
    a: 'An open-source (Apache 2.0), self-hosted proxy for OpenAI-compatible LLM APIs. It replaces the personal data and secrets it detects before a request goes to the model provider, and restores them in the reply your application receives.',
  },
  {
    q: 'Do I need an API key to try it?',
    a: 'No. The one-minute trial points the proxy at a local stand-in for the model provider, so nothing calls a real model and nothing costs money.',
  },
  {
    q: 'Which data does it detect?',
    a: 'Structured identifiers by pattern (emails, card numbers, SSNs, API keys and others), high-entropy secrets, and names when a local NER model or a name-detection service you run is configured. The supported types page in the docs lists each type. It does not promise to find every value; the limitations page says what it misses.',
  },
  {
    q: 'Can I test a gateway I already use?',
    a: 'Yes. pii-leak-benchmark works against any OpenAI-compatible gateway, including LiteLLM, Portkey and NeMo Guardrails, and reports per data type whether the value reached the provider.',
  },
  {
    q: 'Does it run without internet access?',
    a: 'Yes. Detection runs locally, and in air-gapped mode the proxy sends masked requests to an internal model gateway.',
  },
];

const STRUCTURED_DATA = {
  '@context': 'https://schema.org',
  '@graph': [
    ...PACKAGES.map((pkg) => ({
      '@type': 'SoftwareApplication',
      name: pkg.name,
      description: pkg.what,
      applicationCategory: 'DeveloperApplication',
      operatingSystem: 'Linux, macOS, Windows',
      license: 'https://www.apache.org/licenses/LICENSE-2.0',
      offers: {'@type': 'Offer', price: '0', priceCurrency: 'USD'},
      url: `https://llmshieldproxy.com${pkg.to}`,
      codeRepository: 'https://github.com/ninadphalak/LLM-Shield-Proxy',
      author: {'@type': 'Person', name: 'Ninad Phalak'},
    })),
    {
      '@type': 'FAQPage',
      mainEntity: FAQ.map(({q, a}) => ({
        '@type': 'Question',
        name: q,
        acceptedAnswer: {'@type': 'Answer', text: a},
      })),
    },
  ],
};

function Hero(): ReactNode {
  const version = String(useDocusaurusContext().siteConfig.customFields?.latestRelease);
  return (
    <header className={clsx('hero', styles.heroBanner)}>
      <div className="container">
        <span className={styles.heroEyebrow}>Open source · Apache 2.0 · Self-hosted</span>
        <Heading as="h1" className="hero__title">
          Keep personal data out of your LLM requests
        </Heading>
        <p className="hero__subtitle">
          LLM-Shield-Proxy hides emails, card numbers, IDs and secrets before a request reaches
          the model provider, and puts the real values back in the streamed reply. Names of people are
          hidden only with a name model or a name service.
        </p>
        <div className={styles.example}>
          {/* The same three lines as the first screen of the README. */}
          <Exchange
            sent={<>Write to Jane Doe at <b>jane.doe@example.com</b></>}
            received={<>Write to Jane Doe at <b>cynthiajohnson@example.com</b></>}
            back={<>The provider read: Write to Jane Doe at <b>jane.doe@example.com</b></>}
          />
          <p>Jane Doe is still there, because names need a name model or a name service.</p>
        </div>
        <div className={styles.buttons}>
          <Link className="button button--primary button--lg" to="#try-it">
            Try it in a minute
          </Link>
          <Link className="button button--outline button--secondary button--lg" to="/playground">
            See it in your browser
          </Link>
        </div>
        <p className={styles.heroLinks}>
          Using LiteLLM? <Link to="/docs/features/litellm-integration">It is a built-in guardrail</Link>.
          Leaving LLM Guard? <Link to="/docs/coming-from-llm-guard">Start here</Link>.
          Using Claude Code or Codex CLI? <Link to="/docs/coding-agents">One command</Link>.
          Answering a security questionnaire? <Link to="/docs/compliance/security-review">Use these answers</Link>.
          Sending patient data? <Link to="/docs/compliance/patient-data">Start here</Link>.
          Want help trying it? <Link to="/docs/design-partner-pilot">Ask for a 30-day pilot</Link>.
          Already running it? <Link to="/docs/adopters">Add yourself</Link>.
        </p>
        <p className={styles.note}>
          Latest release: <Link to={`/docs/releases/${version}`}>{version}</Link> ·{' '}
          <Link to="/docs/limitations">What it does not do</Link> ·{' '}
          <Link to="/docs/what-is-tested">What is tested, and how</Link>
        </p>
      </div>
    </header>
  );
}

function TryIt(): ReactNode {
  // The id is rendered by this component, so register it for the broken-anchor check.
  useBrokenLinks().collectAnchor('try-it');
  return (
    <section id="try-it" className={styles.section}>
      <div className="container">
        <Heading as="h2">Try it in a minute, with no API key</Heading>
        <p className={styles.lead}>
          The demo starts the proxy and a stand-in for the model provider on your machine, and sends one
          request through. Needs Python 3.11 or later. The same two lines work in Windows PowerShell.
        </p>
        <CodeBlock language="bash">{TRY_IT}</CodeBlock>
        <p className={styles.lead}>It prints what happened. The made-up values differ on each run, and the keys are cut short here:</p>
        <Exchange
          sent={<>Please reply to <b>jane.doe@example.com</b> or call <b>+1 415 555 0123</b>. My card is <b>4111 1111 1111 1111</b> and the deploy key is <b>AKIAIOSF...</b></>}
          received={<>Please reply to <b>amaxwell@example.net</b> or call <b>+7 558 890 4669</b>. My card is <b>3538062984274451</b> and the deploy key is <b>AKIAZS4J...</b></>}
          back={<>The provider read: Please reply to <b>jane.doe@example.com</b> or call <b>+1 415 555 0123</b>. My card is <b>4111 1111 1111 1111</b> and the deploy key is <b>AKIAIOSF...</b></>}
        />
        <p className={styles.note}>
          Try your own text with <code>llm-shield-proxy demo --text &quot;...&quot;</code>.
          Have Docker and no Python? <Link to="/docs/proxy#with-docker">Use the container</Link>.
          Want a test with a pass or fail? <Link to="/docs/proxy#run-a-leak-check-with-no-api-key">Run the leak check</Link>.
        </p>
      </div>
    </section>
  );
}

function YourApp(): ReactNode {
  return (
    <section className={clsx(styles.section, styles.alt)}>
      <div className="container">
        <Heading as="h2">Then put it in front of your app</Heading>
        <p className={styles.lead}>
          Start the proxy. It reads your provider key from the shell, so your app no longer needs it:
        </p>
        <CodeBlock language="bash">{START_PROXY}</CodeBlock>
        <p className={styles.lead}>Then change the base URL and the key in your app. The rest of your code stays the same:</p>
        <CodeBlock language="python">{CHANGE_CLIENT}</CodeBlock>
        <p className={styles.note}>
          Using Anthropic, pip or PowerShell? <Link to="/docs/proxy#anthropic">See the quick start</Link>.
          Using LiteLLM, Open WebUI, n8n, LangChain or the Vercel AI SDK?{' '}
          <Link to="/docs/use-with-your-tools">Find your tool</Link>.
        </p>
      </div>
    </section>
  );
}

function HowItWorks(): ReactNode {
  return (
    <section className={styles.section}>
      <div className="container">
        <Heading as="h2">How it works</Heading>
        <ol className={styles.steps}>
          {STEPS.map((step) => (
            <li key={step.title}>
              <strong>{step.title}</strong>
              <span>{step.body}</span>
            </li>
          ))}
        </ol>
        <p className={styles.note}>
          <Link to="/docs/architecture">Architecture</Link> ·{' '}
          <Link to="/docs/what-is-tested">What is tested, and how</Link> ·{' '}
          <Link to="/docs/limitations">What it does not do</Link> ·{' '}
          <Link to="/docs/conformance/results">Published test results</Link>
        </p>
      </div>
    </section>
  );
}

function Packages(): ReactNode {
  return (
    <section className={clsx(styles.section, styles.alt)}>
      <div className="container">
        <Heading as="h2">Four tools, each usable on its own</Heading>
        <div className={styles.grid}>
          {PACKAGES.map((pkg) => (
            <Link key={pkg.name} to={pkg.to} className={styles.card}>
              <span className={styles.cardFor}>{pkg.forWho}</span>
              <Heading as="h3">{pkg.name}</Heading>
              <p>{pkg.what}</p>
              <code>{pkg.install}</code>
            </Link>
          ))}
        </div>
      </div>
    </section>
  );
}

function Faq(): ReactNode {
  return (
    <section className={styles.section}>
      <div className="container">
        <Heading as="h2">Questions</Heading>
        {FAQ.map(({q, a}) => (
          <details key={q} className={styles.faq}>
            <summary>{q}</summary>
            <p>{a}</p>
          </details>
        ))}
      </div>
    </section>
  );
}

export default function Home(): ReactNode {
  return (
    <Layout
      title="Open-source PII redaction proxy for LLM APIs"
      description="Open-source proxy that replaces the personal data and secrets it detects in LLM requests and restores them in the reply. Self-hosted. Try it with no API key.">
      <Head>
        <script type="application/ld+json">{JSON.stringify(STRUCTURED_DATA)}</script>
      </Head>
      <Hero />
      <main>
        <TryIt />
        <YourApp />
        <HowItWorks />
        <Packages />
        <Faq />
        <div className={clsx('container', styles.subscribe)}>
          <SubscribeSection />
        </div>
      </main>
    </Layout>
  );
}
