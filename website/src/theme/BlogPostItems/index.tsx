import type {ReactNode} from 'react';
import Link from '@docusaurus/Link';
import BlogPostItems from '@theme-original/BlogPostItems';
import type BlogPostItemsType from '@theme/BlogPostItems';
import type {WrapperProps} from '@docusaurus/types';

type Props = WrapperProps<typeof BlogPostItemsType>;

/** Adds two short paragraphs above every list of articles. The list itself is the theme's own. */
export default function BlogPostItemsWrapper(props: Props): ReactNode {
  return (
    <>
      <p>
        <strong>About these articles.</strong> Practical guides, each checked against the code or a
        public source. Product documentation is under the Proxy tab.
      </p>
      <p>
        To follow new articles, add the <Link to="pathname:///articles/rss.xml">articles feed (RSS)</Link>{' '}
        to a feed reader.
      </p>
      <BlogPostItems {...props} />
    </>
  );
}
