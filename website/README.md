# Website

This website is built using [Docusaurus](https://docusaurus.io/), a modern static website generator.

## Installation

```bash
npm install
```

**Note**: feel free to use the package manager of your choice.

## Local Development

```bash
npm run start
```

This command starts a local development server and opens up a browser window. Most changes are reflected live without having to restart the server.

## Build

```bash
npm run build
```

This command generates static content into the `build` directory and can be served using any static contents hosting service.

## Articles

An article is a file in `blog/` whose name starts with its date, such as `2027-01-05-my-article.md`. It is published
on that date (UTC). A production build leaves out later articles, and the `deploy-docs.yml` workflow builds and deploys
the site once a day. If a run fails, the live site stays as it is and the next run publishes the article.

- To hold an article back, add `draft: true` to its front matter. It then stays hidden on every date.
- To move it, rename the file. If the front matter has a `date:`, change it too.
- To see the site as it will be on a day, run `ARTICLES_AS_OF=2027-01-05 npm run build`. `npm run start` shows every article.

A file that waits for its date can already be read in this public repository.

## Pages in other languages

The quick start, `docs/proxy.md`, has a German copy, `docs/proxy.de.md`, and a French one, `docs/proxy.fr.md`. The rest
of the site is in English, so the site has one locale and no language menu. After a change to the English page, make the
same change in the other two. `tests/test_translated_quick_start.py` fails when a command, an output block, a setting, a
link or a section differs. It cannot see that a sentence is out of date.

## Deployment

Using SSH:

```bash
USE_SSH=true npm run deploy
```

Not using SSH:

```bash
GIT_USER=<Your GitHub username> npm run deploy
```

If you are using GitHub Pages for hosting, this command is a convenient way to build the website and push to the `gh-pages` branch.
