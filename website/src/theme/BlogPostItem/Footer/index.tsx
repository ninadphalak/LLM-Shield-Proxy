import type {ReactNode} from 'react';
import {useBlogPost} from '@docusaurus/plugin-content-blog/client';
import Footer from '@theme-original/BlogPostItem/Footer';
import {SubscribeSection} from '@site/src/components/SecurityList';

/** Adds the signup form at the end of an article, not in the lists of articles. */
export default function BlogPostItemFooterWrapper(): ReactNode {
  const {isBlogPostPage} = useBlogPost();
  return (
    <>
      <Footer />
      {isBlogPostPage && <SubscribeSection />}
    </>
  );
}
