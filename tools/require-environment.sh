#!/usr/bin/env bash
# Refuses to continue unless a deployment environment's protection rules are configured: a
# reviewer who is not the tag pusher, no administrator bypass, and a deployment policy admitting
# exactly `v*` tags. The environment is all that stands between a pushed tag and a registry
# token, and GitHub creates a missing one unprotected on first use.
# Usage (in a job holding `actions: read`, with GH_TOKEN set): require-environment.sh <name>
set -euo pipefail

name="${1:?usage: require-environment.sh <environment>}"
environment_json="${RUNNER_TEMP}/${name}-environment.json"
policies_json="${RUNNER_TEMP}/${name}-policies.json"
gh api "repos/${GITHUB_REPOSITORY}/environments/${name}" > "${environment_json}"
gh api "repos/${GITHUB_REPOSITORY}/environments/${name}/deployment-branch-policies?per_page=100" \
  > "${policies_json}"
node - "${name}" "${environment_json}" "${policies_json}" <<'NODE'
const fs = require("node:fs");
const name = process.argv[2];
const environment = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const policies = JSON.parse(fs.readFileSync(process.argv[4], "utf8"));
const reviewers = environment.protection_rules?.find((rule) => rule.type === "required_reviewers");
if (!reviewers?.reviewers?.length) {
  throw new Error(`the ${name} environment must have at least one required reviewer`);
}
if (reviewers.prevent_self_review !== true) {
  throw new Error(`the ${name} environment must prevent self-review`);
}
// An admin who may bypass could approve their own tag past the reviewer rule.
if (environment.can_admins_bypass !== false) {
  throw new Error(`the ${name} environment must not let administrators bypass it`);
}
const policy = environment.deployment_branch_policy;
if (!policy?.custom_branch_policies || policy.protected_branches) {
  throw new Error(`the ${name} environment must use a custom v*-tag-only deployment policy`);
}
const rules = policies.branch_policies ?? [];
if (policies.total_count !== 1 || rules.length !== 1 || rules[0].name !== "v*" || rules[0].type !== "tag") {
  throw new Error(`the ${name} environment must allow exactly the v* tag pattern`);
}
NODE
