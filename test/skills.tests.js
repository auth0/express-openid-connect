'use strict';

/**
 * Agent skills (skills/<feature>/SKILL.md).
 *
 * A release records the SDK version in every skill through `.shiprc`. That
 * only bumps the files it lists, and only when the stamp equals the last
 * release. A skill that is unlisted or stamped with another version would keep
 * a stale version without any error, so these tests fail instead. Files are
 * read as text and never required.
 */
const assert = require('chai').assert;
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const read = (file) => fs.readFileSync(path.join(root, file), 'utf8');

// `.version` holds the last release (v3.4.1, or v3.5.0-beta.0). The .shiprc
// pattern only writes MAJOR.MINOR.PATCH, so compare without the prerelease.
const release = read('.version').trim().replace(/^v/, '').split('-')[0];

const SHIPRC_PATTERN = 'library_version: {MAJOR}.{MINOR}.{PATCH}';
const FRONTMATTER = /^---\n([\s\S]*?)\n---\n/;

const skillsDir = path.join(root, 'skills');
const skills = fs
  .readdirSync(skillsDir)
  .filter((name) => fs.statSync(path.join(skillsDir, name)).isDirectory());

const frontmatter = (skill) =>
  read(`skills/${skill}/SKILL.md`).match(FRONTMATTER)?.[1] ?? '';

describe('agent skills', () => {
  skills.forEach((skill) => {
    it(`${skill}: valid frontmatter, current version`, () => {
      const fm = frontmatter(skill);
      assert.strictEqual(fm.match(/^name: (\S+)$/m)?.[1], skill);
      assert.match(fm, /^description: \S/m);
      assert.strictEqual(
        fm.match(/^ {2}library_version: (\S+)$/m)?.[1],
        release,
      );
    });
  });

  it('.shiprc bumps exactly the skills on disk', () => {
    const files = JSON.parse(read('.shiprc')).files;
    const listed = Object.keys(files)
      .filter((file) => file.startsWith('skills/'))
      .sort();
    const onDisk = skills.map((skill) => `skills/${skill}/SKILL.md`).sort();

    assert.deepEqual(listed, onDisk);

    // A bare [] entry would rewrite every occurrence of the version in a skill.
    const wrongPattern = listed.filter(
      (file) =>
        JSON.stringify(files[file]) !== JSON.stringify([SHIPRC_PATTERN]),
    );
    assert.deepEqual(wrongPattern, []);
  });

  it('is included in the published package', () => {
    assert.include(JSON.parse(read('package.json')).files, 'skills');
  });
});
