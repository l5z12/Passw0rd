#!/usr/bin/env node
// Commits staged git changes via GitHub's GraphQL createCommitOnBranch mutation so
// GitHub signs the commit server-side (Verified signature for the GitHub App token).
// Uses a temporary ref so an existing open PR on the target branch is never closed.

import { execFileSync } from "node:child_process";
import fs from "node:fs";

const [branch, headline] = process.argv.slice(2);
const token = process.env.GITHUB_TOKEN;
const repoFull = process.env.GITHUB_REPOSITORY;
const apiBase = (process.env.GITHUB_API_URL || "https://api.github.com").replace(/\/$/, "");
const graphqlUrl = process.env.GITHUB_GRAPHQL_URL || `${apiBase}/graphql`;

if (!branch || !headline) {
  throw new Error("Usage: node .github/scripts/signed-commit.mjs <branch> <headline>");
}
if (!token || !repoFull || !repoFull.includes("/")) {
  throw new Error("GITHUB_TOKEN and GITHUB_REPOSITORY (owner/repo) are required");
}

function git(...args) {
  return execFileSync("git", args, { encoding: "utf8" });
}

function encodeRefPath(name) {
  return name.split("/").map(encodeURIComponent).join("/");
}

async function api(url, init) {
  const res = await fetch(url, {
    ...init,
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github+json",
      "Content-Type": "application/json",
      "User-Agent": "passw0rd-release-script",
      "X-GitHub-Api-Version": "2022-11-28",
      ...init?.headers,
    },
  });
  const text = await res.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  return { res, text, json };
}

// Parse staged additions, modifications, and deletions (NUL-delimited, no rename pairing).
const raw = git("diff", "--cached", "--name-status", "-z", "--no-renames");
const parts = raw.split("\0").filter((s) => s.length > 0);
const additions = [];
const deletions = [];

for (let i = 0; i < parts.length; i += 2) {
  const status = parts[i];
  const filePath = parts[i + 1];
  if (!filePath) {
    throw new Error(`Malformed git diff output near index ${i}`);
  }
  if (status === "D") {
    deletions.push({ path: filePath });
  } else if (status === "A" || status === "M" || status === "T") {
    additions.push({
      path: filePath,
      contents: fs.readFileSync(filePath).toString("base64"),
    });
  } else {
    throw new Error(`Unsupported staged change status '${status}' for ${filePath}`);
  }
}

if (additions.length === 0 && deletions.length === 0) {
  throw new Error("No staged changes to commit");
}

const headSha = git("rev-parse", "HEAD").trim();
const tmpBranch = `${branch}-tmp-${Date.now()}`;
const refsUrl = `${apiBase}/repos/${repoFull}/git/refs`;

const createTmp = await api(refsUrl, {
  method: "POST",
  body: JSON.stringify({ ref: `refs/heads/${tmpBranch}`, sha: headSha }),
});
if (!createTmp.res.ok) {
  throw new Error(`Failed to create temp ref ${tmpBranch}: ${createTmp.res.status} ${createTmp.text}`);
}

let newOid;
try {
  const fileChanges = {};
  if (additions.length > 0) fileChanges.additions = additions;
  if (deletions.length > 0) fileChanges.deletions = deletions;

  const commitRes = await api(graphqlUrl, {
    method: "POST",
    body: JSON.stringify({
      query: `mutation($input: CreateCommitOnBranchInput!) {
        createCommitOnBranch(input: $input) {
          commit { oid }
        }
      }`,
      variables: {
        input: {
          branch: {
            repositoryNameWithOwner: repoFull,
            branchName: tmpBranch,
          },
          expectedHeadOid: headSha,
          message: { headline },
          fileChanges,
        },
      },
    }),
  });

  if (!commitRes.res.ok || commitRes.json?.errors?.length) {
    throw new Error(`createCommitOnBranch failed: ${commitRes.res.status} ${commitRes.text}`);
  }
  newOid = commitRes.json?.data?.createCommitOnBranch?.commit?.oid;
  if (!newOid) {
    throw new Error(`Missing commit OID in GraphQL response: ${commitRes.text}`);
  }

  const targetRefUrl = `${refsUrl}/heads/${encodeRefPath(branch)}`;
  const updateTarget = await api(targetRefUrl, {
    method: "PATCH",
    body: JSON.stringify({ sha: newOid, force: true }),
  });

  if (updateTarget.res.status === 404 || updateTarget.res.status === 422) {
    const createTarget = await api(refsUrl, {
      method: "POST",
      body: JSON.stringify({ ref: `refs/heads/${branch}`, sha: newOid }),
    });
    if (!createTarget.res.ok) {
      throw new Error(`Failed to create ref ${branch}: ${createTarget.res.status} ${createTarget.text}`);
    }
  } else if (!updateTarget.res.ok) {
    throw new Error(`Failed to update ref ${branch}: ${updateTarget.res.status} ${updateTarget.text}`);
  }
} finally {
  const delTmp = await api(`${refsUrl}/heads/${encodeRefPath(tmpBranch)}`, { method: "DELETE" });
  if (!delTmp.res.ok && delTmp.res.status !== 404) {
    console.warn(`Warning: failed to delete temp ref ${tmpBranch}: ${delTmp.res.status}`);
  }
}

// Sync local checkout onto the verified remote commit so Knope's CreatePullRequest sees it.
git("reset", "--hard", "HEAD");
git("fetch", "origin", branch);
git("checkout", "-B", branch, `origin/${branch}`);
console.log(`Created verified commit ${newOid} on ${branch}`);
