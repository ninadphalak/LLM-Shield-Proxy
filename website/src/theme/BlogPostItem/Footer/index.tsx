import type {ReactNode} from 'react';
import {useBlogPost} from '@docusaurus/plugin-content-blog/client';
import Footer from '@theme-original/BlogPostItem/Footer';
import ArticleComments from '@site/src/components/ArticleComments';
import {SubscribeSection} from '@site/src/components/SecurityList';

/** Adds the signup form and the comments at the end of an article, not in the lists of articles. */
export default function BlogPostItemFooterWrapper(): ReactNode {
  const {isBlogPostPage, metadata} = useBlogPost();
  return (
    <>
      <Footer />
      {isBlogPostPage && <SubscribeSection />}
      {isBlogPostPage && <ArticleComments key={metadata.permalink} />}
    </>
  );
}
