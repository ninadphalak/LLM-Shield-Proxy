import type {ReactNode} from 'react';
import useDocusaurusContext from '@docusaurus/useDocusaurusContext';
import type {Adopter} from '../../../scripts/site-fields.mjs';

/**
 * The table from ADOPTERS.md, read at build time by docusaurus.config.ts. Every cell is plain
 * text, and a link is present only when it was a plain https URL.
 */
export default function AdoptersList(): ReactNode {
  const {siteConfig} = useDocusaurusContext();
  const adopters = (siteConfig.customFields?.adopters ?? []) as Adopter[];
  if (adopters.length === 0) {
    return <p>Nobody has added themselves yet.</p>;
  }
  return (
    <table>
      <thead>
        <tr>
          <th>Name</th>
          <th>How it is used</th>
          <th>Stage</th>
        </tr>
      </thead>
      <tbody>
        {adopters.map((adopter, index) => (
          <tr key={index}>
            <td>
              {adopter.link ? (
                <a href={adopter.link} rel="noopener noreferrer nofollow">
                  {adopter.name}
                </a>
              ) : (
                adopter.name
              )}
            </td>
            <td>{adopter.use}</td>
            <td>{adopter.stage}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
